rule Trojan_Win64_Tedy_A_2147828733_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.A!MTB"
        threat_id = "2147828733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {66 44 39 65 06 74 39 48 03 fd 8b 47 fc 85 c0 74 21 44 8b 07 44 8b c8 8b 57 f8 4d 03 c7 49 03 d6 4c 89 64 24 20 48 8b cb ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_A_2147828733_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.A!MTB"
        threat_id = "2147828733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "main.handleFetchTelegramZip" ascii //weight: 30
        $x_20_2 = "main.handleFetchWalletZip" ascii //weight: 20
        $x_10_3 = "main.handleScanWallets" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_A_2147828733_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.A!MTB"
        threat_id = "2147828733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {45 0f 43 fe 41 0f b6 ef 31 dd ?? ?? ?? ?? 00 01 41 c1 ef ?? 41 31 df ?? ?? ?? ?? 01 00 01 48 ff c7 48 39 fe 75}  //weight: 30, accuracy: Low
        $x_20_2 = {4d 31 c1 4c 89 ca 48 c1 e2 11 4c 31 ca 49 89 d0 49 c1 e8 ?? 44 32 04 08 44 88 04 03 48 ff c0 48 3d ?? ?? 00 00 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_A_2147828733_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.A!MTB"
        threat_id = "2147828733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "=== Zshell Built-in Commands ===" ascii //weight: 10
        $x_5_2 = "EXE hollow injection failed" ascii //weight: 5
        $x_3_3 = "keylogger started" ascii //weight: 3
        $x_2_4 = "PE data truncated" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_A_2147828733_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.A!MTB"
        threat_id = "2147828733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Stealers executed" ascii //weight: 2
        $x_1_2 = "Keylogger started" ascii //weight: 1
        $x_1_3 = "Webcam frame captured and uploaded" ascii //weight: 1
        $x_1_4 = "Microphone recording uploaded" ascii //weight: 1
        $x_1_5 = "Screenshot captured and uploaded" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_A_2147828733_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.A!MTB"
        threat_id = "2147828733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "outra instancia detectada, aguardando ate 30s ela liberar..." ascii //weight: 1
        $x_2_2 = "outra instancia ainda rodando apos 30s, abortando" ascii //weight: 2
        $x_3_3 = "outra instancia liberou mutex, prosseguindo" ascii //weight: 3
        $x_4_4 = "%stask_sys_%s.xml" ascii //weight: 4
        $x_5_5 = "loop principal saiu, desconectando..." ascii //weight: 5
        $x_6_6 = "%u arquivos, %u bytes payload, xor=%02x%02x%02x%02x" ascii //weight: 6
        $x_7_7 = "schtasks /Delete /TN \"%s\" /F" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_B_2147828754_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.B!MTB"
        threat_id = "2147828754"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 0f fe c5 66 0f 38 00 c4 c4 e2 7d 30 c8 c4 e2 7d 30 c2 66 0f 6e d6 c5 f5 d5 c8 66 0f ?? ?? ?? ?? 62 f2 7e 28 30 cb 66 0f fc da 0f 57 d8 66 0f 7e 1c 18 44 3b ca 0f}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_B_2147828754_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.B!MTB"
        threat_id = "2147828754"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {44 8b 64 24 74 44 39 e0 73 41 89 c1 89 c2 ff c0 83 e1 ?? 8a 8c 0c 84 00 00 00 30 0c 13 eb}  //weight: 30, accuracy: Low
        $x_20_2 = {44 39 e0 0f ?? ?? ?? 00 00 48 89 c2 83 e2 ?? 8a 94 14 84 00 00 00 30 14 03 48 ff c0 eb}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_B_2147828754_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.B!MTB"
        threat_id = "2147828754"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 b8 87 b4 15 76 2a f5 77 b9 48 89 44 24 30 4c 89 74 24 38 0f 28 44 24 30 0f 57 44 24 40 66 0f 7f 44 24 30 c7 44 24 28 01 00 00 00 48 89 74 24 20 48 8d 54 24 30 33 c9 ff 15}  //weight: 10, accuracy: High
        $x_5_2 = {49 bf f5 c1 7b 17 59 f5 77 b9 4c 89 7d 20 49 be 0a 29 6a e5 fc d8 89 ae 4c 89 75 28 48 b8 db a4 03 72 59 f5 77 b9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GHN_2147845256_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GHN!MTB"
        threat_id = "2147845256"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {45 89 f4 41 c0 fc 02 45 00 ec 83 c5 02 46 88 24 38 41 89 ef 0f b6 6c 24 67 40 80 fd 40 74 11 41 c0 e6 06 44 00 f5 4d 63 f7 41 ff c7 42 88 2c 30 45 31 ed e9}  //weight: 10, accuracy: High
        $x_1_2 = "NTI3NTZlNDE3Mw==" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_FG_2147848041_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.FG!MTB"
        threat_id = "2147848041"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 63 84 24 a8 00 00 00 0f b6 84 04 98 04 00 00 8b 8c 24 10 01 00 00 c1 e1 03 48 8b 94 24 a0 04 00 00 48 d3 ea 48 8b ca 0f b6 c9 33 c1 48 63 8c 24 a8 00 00 00 88 84 0c a0 67 00 00 eb 87}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SPS_2147850797_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SPS!MTB"
        threat_id = "2147850797"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {4c 8d 8d 68 01 00 00 45 33 c0 b2 01 8b cb e8 ?? ?? ?? ?? ff c3 83 fb 24 72}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_QC_2147851552_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.QC!MTB"
        threat_id = "2147851552"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 44 8b d3 41 be bf e5 f1 78 48 8b 50 18 48 83 c2 10 48 8b 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKB_2147851855_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKB!MTB"
        threat_id = "2147851855"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {f7 e9 8b c2 c1 e8 1f 03 d0 8d 04 52 2b c8 8b c1 33 c9 83 f8 02 0f 45 c8}  //weight: 15, accuracy: High
        $x_15_2 = {f7 e8 8b c2 c1 e8 1f 03 d0 8d 04 52 44 2b c0 41 8b c0 45 33 c0 83 f8 02 44 0f 45 c0}  //weight: 15, accuracy: High
        $x_10_3 = {41 8b c1 99 2b c2 d1 f8 48 63 c8 48 2b f9 45 84 cc}  //weight: 10, accuracy: High
        $x_10_4 = {41 8b c2 99 2b c2 d1 f8 48 63 c8 4c 2b c1 41 f6 c2 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_15_*) and 1 of ($x_10_*))) or
            ((2 of ($x_15_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_SPK_2147852473_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SPK!MTB"
        threat_id = "2147852473"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f 11 84 24 c0 00 00 00 0f 11 44 24 50 f2 0f 10 05 ?? ?? ?? ?? f2 0f 11 84 24 f0 00 00 00 0f 10 05 ?? ?? ?? ?? 0f 11 8c 24 e0 00 00 00 0f 10 0d ?? ?? ?? ?? 0f 11 84 24 00 01 00 00 0f 10 05 ?? ?? ?? ?? 0f 11 8c 24 10 01 00 00 0f 11 84 24 20 01 00 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPB_2147891569_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPB!MTB"
        threat_id = "2147891569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {49 89 d8 4c 89 f2 48 89 f9 48 83 c7 02 e8 7e ff ff ff 48 89 f0 31 d2 48 83 c6 01 48 f7 f5 41 0f b6 04 14 30 03 48 83 c3 01 49 39 f5 75 d2}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PABC_2147892091_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PABC!MTB"
        threat_id = "2147892091"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 44 24 68 59 00 66 4d c7 44 24 6c 53 54 5e 55 c7 44 24 70 4d 49 66 49 c7 44 24 74 43 49 4e 5f c7 44 24 78 57 09 08 66 c7 44 24 7c 54 4e 5e 56 c7 45 80 56 14 5e 56 66 c7 45 84 56 3a c7 45 c8 43 72 65 61 c7 45 cc 74 65 46 69 c7 45 d0 6c 65 4d 61 c7 45 d4 70 70 69 6e 66 c7 45 d8 67 41 c6 45 da 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NTD_2147895927_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NTD!MTB"
        threat_id = "2147895927"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 63 c3 48 03 c0 49 83 24 c4 00 33 c0 eb db 48 89 5c 24 ?? 48 89 6c 24 ?? 48 89 74 24 ?? 57 48 83 ec 20 bf ?? ?? ?? ?? 48 8d 1d 60 f5 0a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NTD_2147895927_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NTD!MTB"
        threat_id = "2147895927"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f 84 23 01 00 00 85 c9 75 4a c7 05 9f 9d 01 00 ?? ?? ?? ?? 48 8d 15 e0 f0 00 00 48 8d 0d a1 f0 00 00 e8 44 4a}  //weight: 5, accuracy: Low
        $x_1_2 = "://ftp.2qk.cn/HD1-2.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NTD_2147895927_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NTD!MTB"
        threat_id = "2147895927"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "pod paczke BlazingPack" ascii //weight: 1
        $x_1_2 = "bledna licencja lub jestes zjebany" ascii //weight: 1
        $x_1_3 = "villadentex.pl" ascii //weight: 1
        $x_1_4 = "Classes loaded succesfuly" ascii //weight: 1
        $x_1_5 = "pod paczke Lunar Client" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RB_2147897550_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RB!MTB"
        threat_id = "2147897550"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {6c 24 38 48 8d 6c 24 38 48 b8 ba 06 e2 3b 5d 04}  //weight: 1, accuracy: High
        $x_1_2 = "ibhchocjdb/kfapioijci/fjfkdpkdco/fjfkdpkdco/kbpchiokil.Egcgaefamc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_EM_2147898412_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.EM!MTB"
        threat_id = "2147898412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {30 84 0d 18 05 00 00 48 ff c1 48 83 f9 25 72 ed}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NT_2147899511_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {e8 2e 62 00 00 44 8b cb 4c 8b c0 33 d2 48 8d 0d ?? ?? ?? ?? e8 aa e8 ff ff}  //weight: 3, accuracy: Low
        $x_3_2 = {e8 0a 31 00 00 e8 0d 31 00 00 48 8d 2d ?? ?? ?? ?? 48 8d 15 55 00 02 00 41 b8 00 10 00 00 48 89 e9}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NT_2147899511_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {49 8b c0 48 f7 e1 48 c1 ea ?? 48 8d 04 92 48 2b c8 0f b6 44 0d ?? 4b 8d 0c 39 41 00 41 ?? 49 8b c0 48 f7 e1 48 c1 ea}  //weight: 3, accuracy: Low
        $x_1_2 = "runas" ascii //weight: 1
        $x_1_3 = "BackDoor.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NT_2147899511_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {84 c0 0f 84 36 01 00 00 40 32 f6 40 88 74 24 ?? e8 d6 f9 ff ff 8a d8 8b 0d 8a dd 05 00 83 f9 01 0f 84 23 01 00 00 85 c9 75 4a c7 05 73 dd 05 00 01 00 00 00 48 8d 15 6c 75 03 00 48 8d 0d 15 75 03 00}  //weight: 3, accuracy: Low
        $x_1_2 = "ROSHandler" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NT_2147899511_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "HusClass" ascii //weight: 1
        $x_1_2 = "Key doesnt exist !" ascii //weight: 1
        $x_1_3 = "TTRs Internal Slotted" ascii //weight: 1
        $x_1_4 = "WORK ONLY ON EAC" ascii //weight: 1
        $x_1_5 = "vvsk2nJWPd" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NT_2147899511_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8d 0d 8f 88 02 00 48 89 44 24 ?? 48 89 0b 48 8d 53 ?? 0f 57 c0 c6 44 24 ?? 01 48 8d 4c 24 ?? 0f 11 02 e8}  //weight: 2, accuracy: Low
        $x_1_2 = {45 33 c9 4c 8d 44 24 ?? ba f4 01 00 00 48 8d 4c 24 ?? e8 f4 5b ff ff 48 8d 15 ed 6b 03 00 48 8d 4c 24}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NT_2147899511_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {41 ff c0 48 ff c2 48 83 c0 28 49 3b d1 7c e1 eb 19 49 63 c0 48 8d 0c 80 41 8b 44 ca ?? 41 8b 74 ca ?? 4a 8d 1c 38 4e 8d 24 28 41 8b 04 24 4c 8b ac 24 48 03 00 00}  //weight: 3, accuracy: Low
        $x_1_2 = "exploitation d" ascii //weight: 1
        $x_1_3 = "EXPLOIT\\BINARY" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NT_2147899511_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {74 12 45 33 c0 41 8d 50 ?? 33 c9 48 8b 03 ff 15 d1 2f 00 00 e8 f8 06 00 00 48 8b d8 48 83 38 ?? 74 14 48 8b c8}  //weight: 5, accuracy: Low
        $x_1_2 = "Fix Fake Damage" ascii //weight: 1
        $x_1_3 = "CARLOS CHEAT" ascii //weight: 1
        $x_1_4 = "AARYAN V4X - Sniper Panel" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NT_2147899511_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {66 0f 6f 4c 24 ?? 48 8d 54 24 ?? 48 8d 0d 97 68 02 00 48 89 74 24 ?? 48 89 74 24 ?? 0f 29 4c 24 ?? e8 33 75 00 00 0f b6 33 4c 89 e1 c6 03 00}  //weight: 3, accuracy: Low
        $x_2_2 = {80 3b 00 75 11 40 88 33 40 84 f6 75 09 4c 89 e9 e8 bf 75 00 00}  //weight: 2, accuracy: High
        $x_1_3 = "Attempting to rename file name" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NT_2147899511_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "regedit.exe" ascii //weight: 1
        $x_1_2 = "FortniteClient-Win64-Shipping.exe" ascii //weight: 1
        $x_5_3 = {43 00 3a 00 5c 00 55 00 73 00 65 00 72 00 73 00 5c 00 [0-79] 5c 00 78 00 36 00 34 00 5c 00 52 00 65 00 6c 00 65 00 61 00 73 00 65 00 5c 00 6e 00 6f 00 67 00 69 00 62 00 6f 00 67 00 69 00 2e 00 70 00 64 00 62 00}  //weight: 5, accuracy: Low
        $x_5_4 = {43 3a 5c 55 73 65 72 73 5c [0-79] 5c 78 36 34 5c 52 65 6c 65 61 73 65 5c 6e 6f 67 69 62 6f 67 69 2e 70 64 62}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 2 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_NT_2147899511_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NT!MTB"
        threat_id = "2147899511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "start /min cmd.exe /c powershell -WindowStyle Hidden -Command" ascii //weight: 1
        $x_2_2 = "iwr -Uri 'https://exo-api.tf/Stb/Retev.php" ascii //weight: 2
        $x_1_3 = {2d 00 4f 00 75 00 74 00 46 00 69 00 6c 00 65 00 20 00 24 00 65 00 6e 00 76 00 3a 00 41 00 50 00 50 00 44 00 41 00 54 00 41 00 5c 00 [0-47] 2e 00 65 00 78 00 65 00 3b 00 20 00 53 00 74 00 61 00 72 00 74 00 2d 00 50 00 72 00 6f 00 63 00 65 00 73 00 73 00 20 00 2d 00 46 00 69 00 6c 00 65 00 50 00 61 00 74 00 68 00 20 00 24 00 65 00 6e 00 76 00 3a 00 41 00 50 00 50 00 44 00 41 00 54 00 41 00}  //weight: 1, accuracy: Low
        $x_1_4 = {2d 4f 75 74 46 69 6c 65 20 24 65 6e 76 3a 41 50 50 44 41 54 41 5c [0-47] 2e 65 78 65 3b 20 53 74 61 72 74 2d 50 72 6f 63 65 73 73 20 2d 46 69 6c 65 50 61 74 68 20 24 65 6e 76 3a 41 50 50 44 41 54 41}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_AMBE_2147903244_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AMBE!MTB"
        threat_id = "2147903244"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 63 c8 49 8b c7 48 f7 e1 48 c1 ea 05 48 8d 04 d2 48 c1 e0 02 48 2b c8 42 0f b6 04 21 88 04 1e 48 ff c6 48 83 fe}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPAA_2147905958_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPAA!MTB"
        threat_id = "2147905958"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {0f b6 4c 14 56 31 c8 0f b6 d8 48 8d 44 24 2c}  //weight: 3, accuracy: High
        $x_1_2 = "de_xor" ascii //weight: 1
        $x_1_3 = "de_Rc4" ascii //weight: 1
        $x_1_4 = "de_Aes" ascii //weight: 1
        $x_1_5 = "de_AesRc4Xor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SGA_2147906771_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SGA!MTB"
        threat_id = "2147906771"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "RegFlushKey" ascii //weight: 1
        $x_1_2 = "com.embarcadero.lsasse" wide //weight: 1
        $x_1_3 = "DLLFILE" wide //weight: 1
        $x_1_4 = "logd64" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SMD_2147907280_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SMD!MTB"
        threat_id = "2147907280"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {f7 e9 c1 fa 04 8b c2 c1 e8 ?? 03 d0 0f be c2 6b d0 31 0f b6 c1 ff c1 2a c2 04 39 41 30 40 ff 83 f9 04 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AF_2147907616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AF!MTB"
        threat_id = "2147907616"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {48 89 c2 83 e2 ?? 41 8a 14 10 41 32 14 02 41 88 14 01 48 ff c0 39 c1 7f}  //weight: 11, accuracy: Low
        $x_9_2 = {41 31 d3 44 01 c0 41 c1 c3 ?? 41 31 c2 44 01 dd 41 c1 c2 ?? 31 e9 44 01 d6 c1 c1}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AF_2147907616_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AF!MTB"
        threat_id = "2147907616"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "Windows_Security_Update" ascii //weight: 1
        $x_1_2 = "schtasks /create /tn \"" ascii //weight: 1
        $x_1_3 = "\"\"\" /sc onlogon /rl highest /f" ascii //weight: 1
        $x_1_4 = "Camera stopped" ascii //weight: 1
        $x_1_5 = "Killed" ascii //weight: 1
        $x_1_6 = "Keylogger started" ascii //weight: 1
        $x_1_7 = "Executed from URL via PowerShell" ascii //weight: 1
        $x_1_8 = {73 69 6c 65 6e 74 5c 22 20 2d 57 61 69 74 20 2d 45 72 72 6f 72 41 63 74 69 6f 6e 20 53 74 6f 70 3b 20 52 65 6d 6f 76 65 2d 49 74 65 6d 20 5c 22 24 65 6e 76 3a 54 45 4d 50 5c [0-2] 2e 65 78 65 5c 22 20 2d 46 6f 72 63 65 20 2d 45 72 72 6f 72 41 63 74 69 6f 6e 20 53 69 6c 65 6e 74 6c 79 43 6f 6e 74 69 6e 75 65}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_HNA_2147908379_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.HNA!MTB"
        threat_id = "2147908379"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {b8 ff ff ff ff 48 8b b4 24 c0 04 00 00 48 8b 9c 24 b0 04 00 00 48 8b bc 24 a0 04 00 00 48 8b 8c 24 90 04 00 00 48 33 cc}  //weight: 1, accuracy: High
        $x_1_2 = {48 c7 44 24 30 00 00 00 00 4c 8b cf c7 44 24 28 00 00 00 00 45 33 c0 33 d2 48 89 74 24 20 48 8b cb}  //weight: 1, accuracy: High
        $x_1_3 = {4f 70 65 6e 50 72 6f 63 65 73 73 [0-4] 43 72 65 61 74 65 54 6f 6f 6c 68 65 6c 70 33 32 53 6e 61 70 73 68 6f 74 [0-4] 50 72 6f 63 65 73 73 33 32 4e 65 78 74 57 [0-4] 50 72 6f 63 65 73 73 33 32 46 69 72 73 74 57 [0-4] 47 65 74 50 72 6f 63 41 64 64 72 65 73 73 [0-4] 56 69 72 74 75 61 6c 41 6c 6c 6f 63 45 78 [0-4] 43 72 65 61 74 65 52 65 6d 6f 74 65 54 68 72 65 61 64}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RM_2147909344_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RM!MTB"
        threat_id = "2147909344"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 2b d0 8b 42 fc d3 e8 49 89 51 08 41 89 41 18 0f b6 0a 83 e1 0f 4a 0f be 84 11 e8 d7 02 00 42 8a 8c 11 f8 d7 02 00 48 2b d0 8b 42 fc d3 e8 49 89 51 08 41 89 41 1c 0f b6 0a 83 e1 0f 4a 0f be 84 11 e8 d7 02 00}  //weight: 1, accuracy: High
        $x_1_2 = {5c 00 47 00 6f 00 6f 00 67 00 6c 00 65 00 20 00 74 00 72 00 61 00 6e 00 73 00 6c 00 61 00 74 00 65 00 20 00 6d 00 61 00 73 00 74 00 65 00 72 00 5c 00 [0-16] 57 00 72 00 61 00 70 00 70 00 65 00 72 00 5c 00 78 00 36 00 34 00}  //weight: 1, accuracy: Low
        $x_1_3 = {5c 47 6f 6f 67 6c 65 20 74 72 61 6e 73 6c 61 74 65 20 6d 61 73 74 65 72 5c [0-16] 57 72 61 70 70 65 72 5c 78 36 34}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Win64_Tedy_RS_2147909972_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RS!MTB"
        threat_id = "2147909972"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 84 24 00 01 00 00 48 63 40 3c 48 8b 4c 24 48 48 03 c8 48 8b c1 48 63 4c 24 6c 48 6b c9 28 48 8d 84 08 08 01 00 00 48 89 84 24 98 00 00 00 48 8b 84 24 98 00 00 00 8b 40 14 48 8b 8c 24 98 00 00 00 8b 49 10 48 03 c1 48 89 84 24 c8 01 00 00 eb}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AI_2147910092_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AI!MTB"
        threat_id = "2147910092"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {48 8b 4c dc 20 ff d6 48 89 c2 83 c8 ff 48 85 d2 74 06 48 89 14 df 31 c0 48 83 fb 0b 0f 95 c1 85 c0 0f 94 c2 48 ff c3 84 d1 75 d5}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATY_2147911512_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATY!MTB"
        threat_id = "2147911512"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 89 ca 41 8d 0c 18 42 32 4c 00 10 48 c1 fa 08 31 d1 4c 89 ca 49 c1 f9 18 48 c1 fa 10 31 d1 44 31 c9 42 88 4c 00 10 49 ff c0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATY_2147911512_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATY!MTB"
        threat_id = "2147911512"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b d6 48 89 55 97 41 b8 ?? ?? ?? ?? 4c 89 45 9f 88 55 87 c7 45 a7 ?? ?? ?? ?? b1 14 80 f1 55 48 8d 5b 01 49 3b d0 73 1f 48 8d 42 01 48 89 45 97 48 8d 45 87 49 83 f8 0f}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATY_2147911512_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATY!MTB"
        threat_id = "2147911512"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {83 c8 05 88 43 40 48 85 d2 0f 84 54 01 00 00 48 83 7a 18 00 0f 84 39 01 00 00 48 8b 42 18 f0 83 00 01 48 8b 4b 30 48 85 c9 74 06 ff 15 c8 7d 01 00 4c 89 e9 e8 24 1d 00 00 48 8b 4b 28 ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATY_2147911512_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATY!MTB"
        threat_id = "2147911512"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {39 c6 76 1a 69 d2 0d 66 19 00 81 c2 5f f3 6e 3c 89 d1 c1 e9 18 41 30 0c 04 48 ff c0}  //weight: 4, accuracy: High
        $x_3_2 = {8a 14 06 89 d1 83 e2 0f c0 e9 04 41 8a 14 10 0f b6 c9 41 8a 0c 08 88 54 43 01 88 0c 43 48 ff c0 48 83 f8 20}  //weight: 3, accuracy: High
        $x_2_3 = "loginusers.vdf" ascii //weight: 2
        $x_1_4 = "del.bat" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATY_2147911512_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATY!MTB"
        threat_id = "2147911512"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 83 c0 10 ff d0 ff 15 ?? ?? ?? ?? 33 d2 b9 c8 00 00 00 f7 f1 8b c2 83 c0 64 4c 8d 0d 3c ff ff ff 44 8b c0 ba ea 03 00 00 48 8b 4c 24 60}  //weight: 2, accuracy: Low
        $x_1_2 = {48 83 c0 10 ff d0 ff 15 ?? ?? ?? ?? 33 d2 b9 96 00 00 00 f7 f1 8b c2 83 c0 32 4c 8d 0d be fe ff ff 44 8b c0 ba eb 03 00 00 48 8b 4c 24 60}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATY_2147911512_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATY!MTB"
        threat_id = "2147911512"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 45 e0 88 85 f0 14 00 00 0f 28 45 c0 0f 28 4d d0 0f 29 8d e0 14 00 00 0f 29 85 d0 14 00 00 31 c9 31 d2 49 89 f8 ff 15 14 49 01 00}  //weight: 1, accuracy: High
        $x_1_2 = {48 8b d7 4c 8b 4d c7 4b 8b 8c cb 20 32 05 00 48 03 ca 8a 04 32 42 88 44 f9 3e ff c7 48 ff c2 48 63 c7}  //weight: 1, accuracy: High
        $x_1_3 = {49 2b f6 4b 8b 8c eb 20 32 05 00 49 03 ce 42 8a 04 36 42 88 44 f9 3e ff c7 49 ff c6 48 63 c7 48 3b c2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPBX_2147912805_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPBX!MTB"
        threat_id = "2147912805"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "taskkill /IM ProcessHacker.exe /F" ascii //weight: 1
        $x_1_2 = "taskkill /IM dnSpy.exe /F" ascii //weight: 1
        $x_1_3 = "taskkill /IM cheatengine-x86_64.exe /F" ascii //weight: 1
        $x_1_4 = "taskkill /IM ollydbg.exe /F" ascii //weight: 1
        $x_1_5 = "taskkill /IM ida64.exe /F" ascii //weight: 1
        $x_1_6 = "taskkill /IM x64dbg.exe /F" ascii //weight: 1
        $x_1_7 = "Stop debugging" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATE_2147912968_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATE!MTB"
        threat_id = "2147912968"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 0f b6 08 49 83 c0 01 31 d9 c1 eb 08 0f b6 c9 33 1c 8a 4c 39 c6}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATE_2147912968_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATE!MTB"
        threat_id = "2147912968"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "ezstat.ru" wide //weight: 5
        $x_1_2 = "Opening connection" wide //weight: 1
        $x_1_3 = "Installing" wide //weight: 1
        $x_1_4 = "Loader" wide //weight: 1
        $x_1_5 = "64 Service Installer" wide //weight: 1
        $x_1_6 = "Cannot get system directory" wide //weight: 1
        $x_1_7 = "Loader might be down, check Discord" wide //weight: 1
        $x_1_8 = "Payload downloaded" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ZQ_2147913604_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ZQ!MTB"
        threat_id = "2147913604"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 44 33 ?? 31 f8 88 44 33 ?? 48 89 fa 48 c1 fa ?? 31 d0 48 89 fa 48 c1 fa ?? 31 d0 48 89 fa 48 83 c7 ?? 48 c1 fa ?? 31 d0 88 44 33}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ZW_2147913634_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ZW!MTB"
        threat_id = "2147913634"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {f3 0f 6f e2 66 0f 61 d3 66 41 0f db c8 66 0f 69 e3 66 0f 61 d4 66 41 0f db d0 66 0f 67 ca 66 0f ef c8 0f 11}  //weight: 1, accuracy: High
        $x_1_2 = {41 32 54 04 ?? 49 c1 f9 ?? 31 ca 48 c1 f9 ?? 44 31 ca 31 ca 41 88 54 04}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ZX_2147913649_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ZX!MTB"
        threat_id = "2147913649"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {32 54 03 10 48 c1 f9 10 31 f2 31 ca 48 89 f1 48 c1 f9 18 31 ca 48 8d 4e 01 88 54 03 10}  //weight: 1, accuracy: High
        $x_1_2 = "static/loader_client_no_literals_compression.bin" ascii //weight: 1
        $x_1_3 = "dXNlcjpRd2VydHkxMjMh" ascii //weight: 1
        $x_1_4 = "updater.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_DA_2147914003_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.DA!MTB"
        threat_id = "2147914003"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 00 48 8d 0d ?? ?? ?? ?? 48 8b 54 24 08 0f b6 0c 11 2b c1 05 00 01 00 00 99 81 e2 ff 00 00 00 03 c2 25 ff 00 00 00 2b c2 48 8b 0c 24 48 8b 54 24 28 48 03 d1 48 8b ca 88 01 48 8b 44 24 08 48 ff c0 33 d2 b9 08 00 00 00 48 f7 f1 48 8b c2 48 89 44 24 08 eb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_DA_2147914003_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.DA!MTB"
        threat_id = "2147914003"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\\\.\\VBoxMiniRdrDN" ascii //weight: 10
        $x_10_2 = "FortniteClient-Win64-Shipping.exe" ascii //weight: 10
        $x_1_3 = "D3D11CreateDeviceAndSwapChain" ascii //weight: 1
        $x_1_4 = "d3d11.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GP_2147914911_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GP!MTB"
        threat_id = "2147914911"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8d 41 aa 30 44 0d a8 48 ff c1 48 83 f9 30 72 f0 c6 45 d9 00 4c 89 7c 24 48 4c 89 7c 24 58 48 c7 44 24 60 0f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPJ_2147914912_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPJ!MTB"
        threat_id = "2147914912"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "cdn.discordapp.com/attachments/1223133498550911067/1231358676225359932/svhost.exe" ascii //weight: 5
        $x_1_2 = "cdn.discordapp.com/attachments" ascii //weight: 1
        $x_1_3 = "ces.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MD_2147915202_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MD!MTB"
        threat_id = "2147915202"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "TestMalvare.pdb" ascii //weight: 1
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 1
        $x_1_3 = "DisableRealtimeMonitoring" wide //weight: 1
        $x_1_4 = "DisableTaskMgr" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NAA_2147915616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NAA!MTB"
        threat_id = "2147915616"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Musquitao\\Desktop\\BR_2023\\LOAD_2023\\DLL-CPP\\D\\x64\\Release\\D.pdb" ascii //weight: 5
        $x_1_2 = "\\Documents" ascii //weight: 1
        $x_1_3 = "SeShutdownPrivilege" ascii //weight: 1
        $x_1_4 = "D.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RF_2147916602_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RF!MTB"
        threat_id = "2147916602"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8d 73 01 0f 1f 40 00 0f 1f 84 00 00 00 00 00 49 8b 14 de 49 8b c5 66 0f 1f 84 00 00 00 00 00 0f b6 0c 02 48 ff c0 41 3a 4c 04 ff 75 1d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_DKZ_2147920721_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.DKZ!MTB"
        threat_id = "2147920721"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8d 50 4f 30 14 08 48 ff c0 48 83 f8 03 72 f1}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KAE_2147921482_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KAE!MTB"
        threat_id = "2147921482"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 8d 50 bf 44 8d 48 20 41 80 fa 1a 45 8d 50 bf 41 0f 42 c1 45 8d 48 20 66 41 83 fa 1a 45 0f 42 c1 44 38 c0}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_C_2147922679_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.C!MTB"
        threat_id = "2147922679"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 c2 83 e2 ?? 0f b6 14 11 30 14 06 48 83 c0 01 4c 39 e0 75}  //weight: 10, accuracy: Low
        $x_1_2 = "_enc" ascii //weight: 1
        $x_1_3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_C_2147922679_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.C!MTB"
        threat_id = "2147922679"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 44 24 5c 8b 0d ?? ?? ?? ?? 33 c1 0f ba e8 1f 89 44 24 5c 8b 44 24 5c 89 84 24 0c 01 00 00 33 c0}  //weight: 20, accuracy: Low
        $x_10_2 = {48 c1 e8 10 48 8b 8c 24 b0 00 00 00 48 c1 e1 10 48 0b c1 48 89 84 24 b0 00 00 00 48 8b 84 24 b8 00 00 00 48 8b 8c 24 b0 00 00 00 48 33 c1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_C_2147922679_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.C!MTB"
        threat_id = "2147922679"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 0f ef c6 66 0f d6 05 ?? ?? ?? 00 f6 15 ?? 41 01 00 66 0f 6e 05 ?? ?? ?? 00 66 41 0f ef c0 66 0f 7e 05 ?? ?? ?? 00 80 35 ?? ?? ?? ?? ?? 80 35 ?? ?? ?? ?? ?? f3 0f 7e 05 ?? ?? ?? 00 66 0f ef c6 66 0f d6 05 ?? ?? ?? 00 f6 15 ?? 41 01 00 66 0f 6e 05 ?? ?? ?? 00 66 41 0f ef c0}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_C_2147922679_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.C!MTB"
        threat_id = "2147922679"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "ollydbg" ascii //weight: 2
        $x_2_2 = "x64dbg" ascii //weight: 2
        $x_2_3 = "x32dbg" ascii //weight: 2
        $x_2_4 = "dnSpy" ascii //weight: 2
        $x_2_5 = "Process Hacker 2" ascii //weight: 2
        $x_2_6 = "Wireshark" ascii //weight: 2
        $x_3_7 = "IDA Pro" ascii //weight: 3
        $x_3_8 = "@FACK YOU Donkey." ascii //weight: 3
        $x_3_9 = "Injected Successfully !" ascii //weight: 3
        $x_3_10 = "Emulator Not Found!" ascii //weight: 3
        $x_3_11 = "netsh advfirewall firewall delete rule name" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 6 of ($x_2_*))) or
            ((2 of ($x_3_*) and 4 of ($x_2_*))) or
            ((3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((5 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_RZ_2147922688_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RZ!MTB"
        threat_id = "2147922688"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "start cmd /C \"color b && title Error && echo" ascii //weight: 1
        $x_1_2 = "certutil -hashfile" ascii //weight: 1
        $x_1_3 = "&& timeout /t 5" ascii //weight: 1
        $x_1_4 = "%s %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x" ascii //weight: 1
        $x_2_5 = {8d 50 7f 30 14 08 48 ff c0 48 83 f8 ?? 72}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RZ_2147922688_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RZ!MTB"
        threat_id = "2147922688"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "lithiumCrypter executed" ascii //weight: 1
        $x_1_2 = "[STUB] PatchExitFunctions" ascii //weight: 1
        $x_1_3 = "[STUB] analysis env" ascii //weight: 1
        $x_1_4 = "[STUB] ParsePayload fail" ascii //weight: 1
        $x_1_5 = "[STUB] sysrestore" ascii //weight: 1
        $x_1_6 = "[STUB] webhook" ascii //weight: 1
        $x_1_7 = "[STUB] RunPE ok" ascii //weight: 1
        $x_1_8 = "NtAllocateVirtualMemory" ascii //weight: 1
        $x_1_9 = "NtCreateThreadEx" ascii //weight: 1
        $x_1_10 = "ReflectiveLoaderEntry" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARA_2147923215_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARA!MTB"
        threat_id = "2147923215"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b7 54 45 40 48 8b 85 ?? ?? ?? ?? 66 89 94 45 f0 02 00 00 48 83 85}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARA_2147923215_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARA!MTB"
        threat_id = "2147923215"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 55 10 48 8b 45 f8 48 01 d0 0f b6 00 48 8b 4d 10 48 8b 55 f8 48 01 ca 32 45 f7 88 02 48 83 45 f8 01 48 8b 45 f8 48 3b 45 18 72 d3}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARA_2147923215_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARA!MTB"
        threat_id = "2147923215"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "curl -F \"image=@" ascii //weight: 2
        $x_2_2 = "\\Microsoft\\Windows\\.winSession" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARA_2147923215_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARA!MTB"
        threat_id = "2147923215"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 14 01 83 f2 7b 41 88 14 04 48 83 c0 01 48 83 f8 0d 75 eb}  //weight: 2, accuracy: High
        $x_2_2 = {48 89 c1 45 89 c2 83 e1 03 48 c1 e1 03 41 d3 ea 45 30 14 01 48 83 c0 01 48 39 c2 75 e3}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARA_2147923215_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARA!MTB"
        threat_id = "2147923215"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 31 c2 8b 84 24 ?? ?? 00 00 48 98 48 31 c2 8b 84 24 ?? ?? 00 00 48 98 48 89 94 c4 ?? ?? 00 00 83 ac 24 ?? ?? 00 00 01 83 bc 24 ?? ?? 00 00 00 79 91}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARA_2147923215_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARA!MTB"
        threat_id = "2147923215"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\Startup\\NVIDIAGraphics.lnk" ascii //weight: 2
        $x_2_2 = "\\Startup\\MicrosoftDefender.lnk" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARA_2147923215_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARA!MTB"
        threat_id = "2147923215"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\source_stealer\\src\\miniz.c" wide //weight: 2
        $x_2_2 = "\\Release\\TelegramStealer.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARA_2147923215_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARA!MTB"
        threat_id = "2147923215"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Set-MpPreference -DisableRealtimeMonitoring $true -DisableScriptScanning $true" ascii //weight: 1
        $x_1_2 = "-DisableBehaviorMonitoring $true -DisableIOAVProtection $true -DisableIntrusionPreventionSystem $true" ascii //weight: 1
        $x_1_3 = "Add-MpPreference -ExclusionPath" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_D_2147923532_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.D!MTB"
        threat_id = "2147923532"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 31 d1 48 d3 e0 b1 01 80 f1 ?? 48 ba ?? ?? ?? ?? ?? ?? ?? ?? 49 b8 ?? ?? ?? ?? ?? ?? ?? ?? 4c 31 c2 f6 c1 01 48 0f 45 d0 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 31 c8 48 09 d0 41 0f b6 52}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GA_2147924836_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GA!MTB"
        threat_id = "2147924836"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_8_1 = "eJuVBxglqjBknVHYaYdaupucmUyKFLeJuVBxglqjBknVHYaYdaupucmUyKFL" ascii //weight: 8
        $x_1_2 = "GetFullPathNameW" ascii //weight: 1
        $x_1_3 = "GetTempFileNameW" ascii //weight: 1
        $x_1_4 = "InitializeSecurityDescriptor" ascii //weight: 1
        $x_1_5 = "CryptCATAdminCalcHashFromFileHandle" ascii //weight: 1
        $x_1_6 = "SetEndOfFile" ascii //weight: 1
        $x_1_7 = "UnknownProduct" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_8_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_GNZ_2147925762_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GNZ!MTB"
        threat_id = "2147925762"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ed 30 e6 33 6a ?? 24 ?? a8 ?? 53 52 01 ba ?? ?? ?? ?? 01 54 f5}  //weight: 5, accuracy: Low
        $x_5_2 = {01 c7 31 04 34 a3 ?? ?? ?? ?? ?? ?? ?? ?? 2b 11 2e 9d c8 67 03 ?? 08 e6 13 09}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NM_2147925901_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NM!MTB"
        threat_id = "2147925901"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {e8 f1 03 00 00 48 c7 44 24 30 00 00 00 00 c7 44 24 28 00 00 00 00 c7 44 24 20 02 00 00 00 48 89 d9 ba 00 00 00 40 41 b8 02 00 00 00 45 31 c9}  //weight: 2, accuracy: High
        $x_1_2 = {48 81 ff 00 80 00 00 41 bc 00 80 00 00 4c 0f 42 e7 4c 89 f1 4c 89 e2 e8 d4 0c 00 00 c7 44 24 70 00 00 00 00 48 c7 44 24 20 00 00 00 00 4c 89 f9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MX_2147926225_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MX!MTB"
        threat_id = "2147926225"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 03 3c 20 77 09 84 c0 74 30 40 84 ff 74 1e 3c 22 75 07 40 84 ff 40 0f 94 c7 8b c8 e8 33 4a 00 00 85 c0 74 03 48 ff c3 48 ff c3}  //weight: 1, accuracy: High
        $x_1_2 = "contoso" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BSA_2147926353_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BSA!MTB"
        threat_id = "2147926353"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "CuzPP.exe" ascii //weight: 10
        $x_1_2 = "GoonEye.exe" ascii //weight: 1
        $x_1_3 = "\\Release\\CuzPP.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPK_2147927072_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPK!MTB"
        threat_id = "2147927072"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Imgui-Blue-loader-master\\Imgui-Blue-loader-master\\ImGui\\imstb_textedit.h" ascii //weight: 3
        $x_2_2 = "blue_loader_imgui" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AST_2147927312_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AST!MTB"
        threat_id = "2147927312"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {30 41 c2 04 84 91 f9 44 09 dd 3e 54 7b 34 18 12 07 0a ed 19 d4 10 f6 13 cc}  //weight: 5, accuracy: High
        $x_5_2 = {32 38 30 04 ee 84 98 ?? ?? ?? ?? 22 0f 32 52 db}  //weight: 5, accuracy: Low
        $x_5_3 = {58 53 51 52 56 57 55 48 89 c3 48 83 eb 05 b9 58 60 ea 00 48 29 cb 50 b8 54 4b 44 00 48 01 d8}  //weight: 5, accuracy: High
        $x_5_4 = {40 43 2b 20 e4 06 31 93 e8 83 b5 c1 88 0b 15 d0 84 3f 54 01 06 80 52 83 10 23 f8 1c 08 a6 3a 20 0c 2a}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Win64_Tedy_ASU_2147927476_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ASU!MTB"
        threat_id = "2147927476"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {5e f6 66 24 80 b1 ?? ?? ?? ?? 9a c8 b9 4e a2 68 0d 41 29 3c 24 b3 05 f2 b2 8e d7 35 14 0f 87 de 53 71}  //weight: 5, accuracy: Low
        $x_5_2 = {bb f0 27 ba ff f3 0c b5 30 cc ec ed 5c 80 31 e7}  //weight: 5, accuracy: High
        $x_5_3 = {64 25 12 a4 6c 35 bc cb ea b9 c9 2d 17 23 6d 7f 97 34 b6 e2 3e}  //weight: 5, accuracy: High
        $x_5_4 = {33 29 89 24 74 20 c3 45 2b ed}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Win64_Tedy_AG_2147927957_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AG!MTB"
        threat_id = "2147927957"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 c8 42 0f b6 0c 31 30 0c 06 48 ff c0 48 39 c7 75}  //weight: 10, accuracy: High
        $x_5_2 = {41 c6 44 24 ?? 50 c6 44 24 ?? 50 c6 44 24 ?? 44 c6 44 24 ?? 41 c6 44 24 ?? 54 c6 44 24 ?? 41 c6 44 24}  //weight: 5, accuracy: Low
        $x_5_3 = {72 c6 44 24 ?? 75 c6 44 24 ?? 6e c6 44 24 ?? 74 c6 44 24 ?? 61 c6 44 24 ?? 73 c6 44 24 ?? 6b c6 44 24 ?? 2e c6 44 24 ?? 65 c6 44 24 ?? 78 c6 44 24 ?? 65 c6 44 24}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AG_2147927957_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AG!MTB"
        threat_id = "2147927957"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "-I <file>   Targets file (IP or IP:port per line)" ascii //weight: 1
        $x_1_2 = "[*] Results saved to: %s" ascii //weight: 1
        $x_1_3 = "-w <file>   Passwords file" ascii //weight: 1
        $x_1_4 = "-U <file>   Usernames file" ascii //weight: 1
        $x_1_5 = "[+] Mode: ULTRAGOD" ascii //weight: 1
        $x_1_6 = "[+] Targets: %d | Users: %d | Passwords: %d" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GB_2147928064_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GB!MTB"
        threat_id = "2147928064"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 55 10 48 8b 45 f8 48 01 d0 0f b6 00 48 8b 4d 10 48 8b 55 f8 48 01 ca 32 45 20 88 02 48 83 45 f8 01 48 8b 45 f8 48 3b 45 18 72 d3}  //weight: 1, accuracy: High
        $x_1_2 = "run_exe_from_memory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GB_2147928064_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GB!MTB"
        threat_id = "2147928064"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 89 5c 24 40 48 83 fb 0d 73 10 40 0f b6 c7 32 44 1c 58 88 04 33 48 ff c3 eb e5}  //weight: 5, accuracy: High
        $x_5_2 = {f7 ef 03 d7 c1 fa 07 8b ca c1 e9 1f 03 d1 69 ca ff 00 00 00 2b f9 33 db 8b cb 40 0f b6 c7 32 44 0c 48 88 44 0c 58 48 ff c1 48 83 f9 0d 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NIT_2147928292_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NIT!MTB"
        threat_id = "2147928292"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 74 24 30 eb 0f 44 8b 63 10 4d 03 e6 49 8b f4 4c 89 64 24 30 4c 89 64 24 28 49 8b 04 24 48 85 c0 74 3a 48 b9 00 00 00 00 00 00 00 80 48 85 c1 49 8b cf 0f b7 d0 75 05 4a 8d 54 30 02 ff 15 ca 9e 17 00 48 89 06 48 85 c0 75 08 33 ff 89 7c 24 20 eb 0e 49 83 c4 08 48 83 c6 08 eb a2}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GE_2147928375_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GE!MTB"
        threat_id = "2147928375"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 c1 32 02 32 44 0d ff 34 82 88 44 0d ff 48 ff c1 48 83 f9 0e 72 e8}  //weight: 1, accuracy: High
        $x_1_2 = "DllInstall" ascii //weight: 1
        $x_1_3 = "DllRegisterServer" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GF_2147928616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GF!MTB"
        threat_id = "2147928616"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 33 08 0f b6 40 08 34 1a 48 89 4c 24 50 88 44 24 58 48 8d 4c 24 30 48 8d 54 24 50 41 b8 09 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = "execute_python_entrypoint" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GCM_2147928681_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GCM!MTB"
        threat_id = "2147928681"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0f b6 00 88 45 f6 80 75 f6 aa 48 8b 45 f8 28 45 f6 0f b6 45 f7 30 45 f6 0f b6 45 f6 c1 e0 04 89 c2 0f b6 45 f6 c0 e8 04 09 d0 88 45 f6 f6 55 f6 0f b6 5d f6 48 8b 45 f8 48 89 c2 48 8b 4d 20 e8 28 80}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARAZ_2147929327_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARAZ!MTB"
        threat_id = "2147929327"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 4c 24 58 4c 89 e2 8d 44 00 02 48 89 5c 24 20 41 b9 01 00 00 00 89 44 24 28 ff 15 ec ef 0e 00}  //weight: 2, accuracy: High
        $x_2_2 = {48 83 c1 01 0f b6 04 10 41 30 01 48 39 cb 75 df}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Tedy_GTR_2147930031_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GTR!MTB"
        threat_id = "2147930031"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {d0 34 b6 39 e3 58 6c 18 22}  //weight: 5, accuracy: High
        $x_5_2 = {9c ec 28 76 ?? a4 32 44 3a ?? 55 1a 8b}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NOP_2147930766_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NOP!MTB"
        threat_id = "2147930766"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {83 c0 07 31 d2 49 f7 f1 41 8a 04 10 48 8b 14 24 30 04 11 48 8b 44 24 ?? 48 83 c0 05 31 d2 49 f7 f1 48 89 54 24 20 48 8b 04 24 48 ff c0 48 89 44 24 ?? 8b 05 e3 63 68 00 8d 50}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CG_2147932206_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CG!MTB"
        threat_id = "2147932206"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {c7 44 24 48 01 00 00 00 ?? 89 ?? 24 30 c7 44 24 28 10 00 00 00 48 89 44 24 20 ff 15}  //weight: 5, accuracy: Low
        $x_5_2 = {c7 44 24 48 01 00 00 00 44 89 64 24 38 48 89 5c 24 30 c7 44 24 28 10 00 00 00 48 89 44 24 20 ff 15}  //weight: 5, accuracy: High
        $x_1_3 = "ChainingModeCBC" wide //weight: 1
        $x_1_4 = "AES" wide //weight: 1
        $x_1_5 = "ObjectLength" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 3 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_CH_2147932207_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CH!MTB"
        threat_id = "2147932207"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Binance" ascii //weight: 1
        $x_1_2 = "Coin98" ascii //weight: 1
        $x_1_3 = "Metamask" ascii //weight: 1
        $x_1_4 = "PaliWallet" ascii //weight: 1
        $x_1_5 = "Phantom" ascii //weight: 1
        $x_1_6 = "Trust Wallet" ascii //weight: 1
        $x_1_7 = "iWallet" ascii //weight: 1
        $x_1_8 = "fhbohimaelbohpjbbldcngcnapndodjp" ascii //weight: 1
        $x_1_9 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii //weight: 1
        $x_1_10 = "dmkamcknogkgcdfhhbddcghachkejeap" ascii //weight: 1
        $x_1_11 = "hpglfhgfnhbgpjdenjgmdgoeiappafln" ascii //weight: 1
        $x_1_12 = "mgffkfbidihjpoaomajlbgchddlicgpn" ascii //weight: 1
        $x_1_13 = "aiifbnbfobpmeekipheeijimdpnlpgpp" ascii //weight: 1
        $x_1_14 = "hmeobnfnfcmdkdcmlblgagmfpfboieaf" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (10 of ($x*))
}

rule Trojan_Win64_Tedy_CJ_2147932209_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CJ!MTB"
        threat_id = "2147932209"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "AppData\\Local\\Steam" ascii //weight: 5
        $x_5_2 = "powershell" ascii //weight: 5
        $x_5_3 = "-NoProfile" ascii //weight: 5
        $x_5_4 = "-WindowStyle Hidden" ascii //weight: 5
        $x_5_5 = "Expand-Archive -Path" ascii //weight: 5
        $x_5_6 = "cmd /c rmdir" ascii //weight: 5
        $x_5_7 = "discord.gg/" ascii //weight: 5
        $x_5_8 = "Verifique sua conexao com a internet" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PYZ_2147933401_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PYZ!MTB"
        threat_id = "2147933401"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {b8 9d 82 97 53 41 f7 e8 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 31 41 0f b6 c0 2a c1 04 33 41 30 01 41 ff c0 4d 8d 49 01 41 83 f8 21 7c d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SPD_2147935383_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SPD!MTB"
        threat_id = "2147935383"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 85 c9 0f 84 ?? 00 00 00 48 8b 83 00 00 00 00 4c 31 e8 48 89 83 00 00 00 00 48 ff c9 [0-50] e9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AE_2147935806_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AE!MTB"
        threat_id = "2147935806"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[WORKER] Nibble-decoded: %lu -> %lu bytes" ascii //weight: 1
        $x_1_2 = "[WORKER] Calling payload SideloadBlock at %p" ascii //weight: 1
        $x_1_3 = "[WORKER] Payload SideloadBlock returned" ascii //weight: 1
        $x_1_4 = "[LOADER] VirtualProtect RWX: %s (err=%lu)" ascii //weight: 1
        $x_1_5 = "AmsiScanBuffer" ascii //weight: 1
        $x_1_6 = "VERSION.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVA_2147935955_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVA!MTB"
        threat_id = "2147935955"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 30 44 0e 0b 41 02 44 0e 0b e2 f4}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AB_2147936820_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AB!MTB"
        threat_id = "2147936820"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {49 89 c0 0f b6 14 01 41 83 e0 07 43 2a 14 03 49 89 c0 41 83 e0 1f 88 14 01 43 32 14 02 88 14 01 48 83 c0 01 49 39 c1 75}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AB_2147936820_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AB!MTB"
        threat_id = "2147936820"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {45 89 c3 41 81 f3 ff ff ff ff 41 81 e3 14 d1 28 6f 41 81 e1 ff ff ff ff 44 09 d2 45 09 cb 44 31 da 83 f2 ff 41 89 c1 41 31 d1 41 21 c1 89 c2 83 f2 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AB_2147936820_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AB!MTB"
        threat_id = "2147936820"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {41 b8 04 01 00 00 48 8d 95 b0 02 00 00 33 c9 ff 15 c9 3b 00 00 85 c0 74 7c c7 44 24 60 70 00 00 00 0f 57 c0 33 c0 0f 11 44 24 64 0f 11 44 24 74 0f 11 45 84 0f 11 45 94 0f 11 45 a4 0f 11 45 b4 48 89 45 c4 89 45 cc c7 44 24 64 40 04 00 00 48 8d 05 48 64 00 00 48 89 44 24 70 48 8d 85 b0 02 00 00 48 89 44 24 78 c7 45 90 01 00 00 00 48 8d 4c 24 60 ff 15 2d 3c 00 00 85 c0 74 18 48 8b 4d c8 48 85 c9}  //weight: 6, accuracy: High
        $x_6_2 = {c7 44 24 60 70 00 00 00 0f 57 c0 33 c0 0f 11 44 24 64 0f 11 44 24 74 0f 11 45 84 0f 11 45 94 0f 11 45 a4 0f 11 45 b4 48 89 45 c4 89 45 cc c7 44 24 64 40 00 00 00 48 8d 05 ab 66 00 00 48 89 44 24 70 48 8d 05 af 66 00 00 48 89 44 24 78 48 8d 4d 20 e8 81 07 00 00 48 89 45 80 48 8d 4d 00 e8 74 07 00 00 48 89 45 88 c7 45 90 01 00 00 00 48 8d 4c 24 60 ff 15 16 3e 00 00 85 c0}  //weight: 6, accuracy: High
        $x_6_3 = "ScreenConnect" ascii //weight: 6
        $x_2_4 = "\" /qb" ascii //weight: 2
        $x_2_5 = "install.res.1033" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPP_2147938483_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPP!MTB"
        threat_id = "2147938483"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "source\\repos\\CVE-2024-20656\\Expl\\x64\\Release" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PGT_2147939099_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PGT!MTB"
        threat_id = "2147939099"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 00 79 00 53 00 74 00 61 00 72 00 74 00 75 00 70 00 41 00 70 00 70}  //weight: 1, accuracy: High
        $x_4_2 = {30 01 48 8d 49 01 48 83 eb 01 75 f4}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PGT_2147939099_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PGT!MTB"
        threat_id = "2147939099"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 33 c4 48 89 84 24 a0 03 00 00 48 8b da 4c 8b f1 48 89 94 24 c0 00 00 00 45 33 ff 44 89 7c 24 30 0f 57 c0 0f 11 02 4c 89 7a 10 4c 89 7a 18 41 b8 0f 05 00 00 48 8d 15 ?? ?? ?? 00 48 8b cb}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AD_2147939495_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AD!MTB"
        threat_id = "2147939495"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f 57 c0 33 c0 0f 11 45 a0 0f 11 45 b0 0f 11 45 c0 0f 11 45 d0 0f 11 45 e0 0f 11 45 f0 0f 11 45 00 4c 89 6d a0 0f 11 45 a8 4c 89 6d b8 48 c7 45 c0 0f 00 00 00 88 45 a8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AD_2147939495_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AD!MTB"
        threat_id = "2147939495"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DEBUG - Crypto" ascii //weight: 1
        $x_1_2 = "Decryption complete: %lu bytes -> %lu bytes" ascii //weight: 1
        $x_1_3 = "Starting decryption..." ascii //weight: 1
        $x_1_4 = "Starting PE execution..." ascii //weight: 1
        $x_1_5 = "ExecuteFile succeeded, resuming thread..." ascii //weight: 1
        $x_1_6 = "ESMK allocated new buffer, freeing old one. New size: %lu" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AH_2147939502_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AH!MTB"
        threat_id = "2147939502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {44 8b c0 41 81 f0 b9 79 37 9e 41 c1 c8 09 8b d0 81 f2 e1 a7 f5 1b c1 ca 0f 8b c8 81 f1 72 f3 6e 3c c1 c9 15 35 a5 a5 a5 a5}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AH_2147939502_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AH!MTB"
        threat_id = "2147939502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {32 db 48 8b 54 24 58 48 83 fa 07 0f 86 c1 00 00 00 48 8b 4c 24 40 48 8d 14 55 02 00 00 00 48 8b c1 48 81 fa 00 10 00 00 0f 82 9f 00 00 00 48 8b 49 f8}  //weight: 1, accuracy: High
        $x_1_2 = "Vixen.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AH_2147939502_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AH!MTB"
        threat_id = "2147939502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {66 48 0f 7e f7 66 0f 73 de ?? 66 49 0f 7e f7 4c 8d 74 24 78 66 48 0f 7e fe 49 83 ff ?? 4c 0f 47 f6}  //weight: 20, accuracy: Low
        $x_30_2 = {44 8b c0 41 81 f0 ?? ?? ?? ?? 41 c1 c8 ?? 8b d0 81 f2 ?? ?? ?? ?? c1 ca ?? 8b c8 81 f1 ?? ?? ?? ?? c1 c9 ?? 35 ?? ?? ?? ?? c1 c8 ?? 44 89 44 24 30}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AH_2147939502_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AH!MTB"
        threat_id = "2147939502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {6d 81 01 00 ff 15 ?? fe 00 00 85 c0 75 17 48 8d 0d 74 81 01 00 e8 [0-2] ff ff b9 10 27 00 00 ff 15 ?? fe 00 00 33 c9 ba 00 a0 0f 00 41 b8 00 30 00 00 44 8d 49 04}  //weight: 6, accuracy: Low
        $x_2_2 = "[+] Connecting to URL for downloading payload" ascii //weight: 2
        $x_2_3 = "[+] Writing executable image into child process" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AJ_2147939503_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AJ!MTB"
        threat_id = "2147939503"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {8b c2 ff c2 83 e0 0f 42 8a 84 20 ?? ?? ?? ?? 30 01 48 ff c1 3b d7 72}  //weight: 12, accuracy: Low
        $x_3_2 = "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}" ascii //weight: 3
        $x_5_3 = "%swup_%d.hta" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_WIV_2147939599_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.WIV!MTB"
        threat_id = "2147939599"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {45 2b c6 41 8b c0 c1 e8 18 32 c1 88 85 ?? 02 00 00 41 8b c0 c1 e8 10 32 c1 88 85 ?? 02 00 00 41 8b c0 c1 e8 08 32 c1 88 85 ?? 02 00 00 44 32 c1 44 88 85 43 02 00 00 33 c0 0f 57 c9 f3 0f 7f 8d 50 02 00 00 48 89 85 60 02 00 00 88 4c 24 50 4c 8d 44 24 50 33 d2 48 8d 8d 50 02 00 00 e8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATYE_2147939644_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATYE!MTB"
        threat_id = "2147939644"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b6 03 40 32 c6 88 44 24 30 48 3b bd ?? ?? ?? ?? 74 0e 88 07 48 ff c7 48 89 bd ?? ?? ?? ?? eb 1b 4c 8d 44 24 30 48 8b d7}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATD_2147939770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATD!MTB"
        threat_id = "2147939770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 d0 0f b6 94 14 ?? ?? ?? ?? 30 14 06 48 83 c0 ?? 48 39 e8 72}  //weight: 5, accuracy: Low
        $x_5_2 = {f1 88 28 92 6d 31 0e 67 e9 b0 4e e4 3e da d9 8b 18 8b 40 8e b0 31 c5 2c 36 7e 43 ff 01 e8 a6 4e 94 a3}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATD_2147939770_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATD!MTB"
        threat_id = "2147939770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8d 8d 00 03 00 00 4c 8d 05 e8 ?? ?? ?? ?? 04 01 00 00 48 8d 8d f0 00 00 00 ?? ?? ?? ?? ?? 4c 8d 8d f0 00 00 00 4c 8d 05 01 2a 00 00 ba 04 01 00 00 48 8d 8d 20 07 00 00 e8 ?? ?? ?? ?? 4c 8d 8d f0 00 00 00 4c 8d 05 f2 29 00 00 ba 04 01 00 00 48 8d 8d 30 09 00 00 e8 b9 0f 00 00 4c 8d 8d f0 00 00 00 4c 8d 05 eb 29 00 00 ba 04 01 00 00 48 8d 8d 10 05 00 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATD_2147939770_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATD!MTB"
        threat_id = "2147939770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f 57 c0 0f 11 45 c8 48 89 45 d8 48 8d 95 a0 03 00 00 48 83 bd b8 03 00 00 0f 48 0f 47 95 a0 03 00 00 48 8d 45 c8 48 89 44 24 48 48 8d 85 20 04 00 00 48 89 44 24 40 4c 89 6c 24 38 4c 89 6c 24 30 44 89 6c 24 28 44 89 6c 24 20 45 33 c9 45 33 c0 33 c9 ff 15}  //weight: 1, accuracy: High
        $x_2_2 = {48 8d 45 27 48 89 75 27 48 89 44 24 50 48 8d 4d 37 89 74 24 48 45 33 c9 89 74 24 40 45 33 c0 89 74 24 38 b2 01 89 74 24 30 89 74 24 28 89 74 24 20 89 75 37 66 c7 45 3b 00 01}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_WL_2147940255_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.WL!MTB"
        threat_id = "2147940255"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 48 8b 40 10 48 89 05 9f 0d 01 00 31 c9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_WL_2147940255_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.WL!MTB"
        threat_id = "2147940255"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "WRL_LOG" ascii //weight: 1
        $x_1_2 = "endico" ascii //weight: 1
        $x_1_3 = "RdiEntry off" ascii //weight: 1
        $x_1_4 = "WinRateLoader" ascii //weight: 1
        $x_1_5 = "CreateThread" ascii //weight: 1
        $x_1_6 = "[stage] key accepted" ascii //weight: 1
        $x_1_7 = "[stage] payload mapped in-process" ascii //weight: 1
        $x_1_8 = "LeyJ0eXBlIjoienp6In0=" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_STAE_2147940713_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.STAE!MTB"
        threat_id = "2147940713"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {89 75 a7 48 8d 1d ba bb 00 00 0f 57 c0 0f 11 45 af 8b d6 48 89 55 bf 41 b8 0f 00 00 00 4c 89 45 c7 88 55 af c7 45 a7 01 00 00 00 b1 3e}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_STAO_2147940714_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.STAO!MTB"
        threat_id = "2147940714"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 81 ec e0 06 00 00 0f 29 70 c8 0f 29 78 b8 44 0f 29 40 a8 44 0f 29 48 98 48 8b 05 01 c5 00 00 48 33 c4 48 89 85 90 05 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AC_2147941745_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AC!MTB"
        threat_id = "2147941745"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {49 2b c8 33 d2 48 8b c6 48 f7 f1 42 0f b6 14 02 41 32 14 31 48 8d 4c 24 30 e8 ?? ?? ?? ?? 48 ff c6 4c 8b 0f 48 8b 47 ?? 49 2b c1 48 3b f0}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AC_2147941745_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AC!MTB"
        threat_id = "2147941745"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Example: hollow-edge.exe \"C:\\Windows\\notepad.exe\" \"hidden.png\"" ascii //weight: 1
        $x_1_2 = "No zTXt chunk with keyword 'embedded_exe' found in the PNG" ascii //weight: 1
        $x_1_3 = "Base64 decode failed:" ascii //weight: 1
        $x_1_4 = "[*] PNG image: " ascii //weight: 1
        $x_1_5 = "Failed to extract executable from hidden.png[+] Successfully extracted payload ( bytes)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KK_2147943868_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KK!MTB"
        threat_id = "2147943868"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {80 32 f8 4d 8d 00 57 48 89 ff 48 8d 3f 5f 48 83 c2 01 4c 39 c2 75 e9}  //weight: 20, accuracy: High
        $x_10_2 = {80 32 fc 4d 89 c9 48 89 ff 4d 89 c9 48 83 c2 01 4c 39 c2 75 eb}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KK_2147943868_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KK!MTB"
        threat_id = "2147943868"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 8d 04 1c 40 88 f1 8a 10 49 8d 44 1d 00 31 d1 88 08 40 0f b6 c6 d1 f8 88 c1 83 f1 b8 40 80 e6 01 40 88 ce 0f 44 f0 48 ff c3 31 d6}  //weight: 20, accuracy: High
        $x_10_2 = {48 8d 14 3f 48 8b 0c 38 4c 01 ea ff d6 85 c0 41 89 c6 74 11}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KK_2147943868_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KK!MTB"
        threat_id = "2147943868"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 b9 00 09 6e 88 f1 ff ff ff 48 8d 34 19 48 8d 76 ec 48 8b 7c 24 50 48 39 37 7d 93}  //weight: 20, accuracy: High
        $x_10_2 = {48 8b 94 24 20 07 00 00 48 81 c2 38 02 00 00 4c 8b 84 24 d0 04 00 00 49 ff c8 48 8b 84 24 10 07 00 00 48 89 cb 48 8b b4 24 18 07 00 00 4c 89 c1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KK_2147943868_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KK!MTB"
        threat_id = "2147943868"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 45 f8 48 63 d0 48 8b 45 10 48 01 d0 0f b6 00 88 45 f7 8b 45 fc 48 63 d0 48 8b 45 20 48 01 d0 0f b6 00 88 45 f6 0f b6 45 f7 0a 45 f6}  //weight: 20, accuracy: High
        $x_10_2 = {89 c2 0f b6 45 f7 22 45 f6 f7 d0 21 d0 88 45 f5 8b 45 f8 48 63 d0 48 8b 45 10 48 01 c2 0f b6 45 f5 88 02 83 45 fc 01 83 45 f8 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KK_2147943868_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KK!MTB"
        threat_id = "2147943868"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 89 5d e0 48 89 5c 24 50 48 89 5c 24 48 48 89 5c 24 40 48 89 5c 24 38 89 5c 24 30 4c 89 74 24 28 4c 89 7c 24 20 4c 8b ce 45 33 c0 ba ff ff 1f 00 48 8d 4d e0 ff}  //weight: 5, accuracy: High
        $x_3_2 = "chrome_decrypt_cookies.txt" ascii //weight: 3
        $x_2_3 = "chrome_decrypt_payments.txt" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KK_2147943868_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KK!MTB"
        threat_id = "2147943868"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "@everyone **NEW IMPLANT ONLINE**" ascii //weight: 5
        $x_4_2 = "Authorization: Bot %s" ascii //weight: 4
        $x_3_3 = "**TOKEN** SYSTEM" ascii //weight: 3
        $x_2_4 = "C:\\Windows\\Temp\\cam.jpg" ascii //weight: 2
        $x_1_5 = "C:\\Windows\\Temp\\wifi.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVD_2147944553_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVD!MTB"
        threat_id = "2147944553"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "38"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {0f b6 45 de 83 e0 01 88 45 f6 83 7d f8 00 7e 1a 0f b6 45 f7 32 45 f6 0f b6 c0 0f b6 55 df 83 e2 01 39 d0 74 4f}  //weight: 30, accuracy: High
        $x_2_2 = "**User:** %s\\n**Computer:** %s\\n**IP:** %s" ascii //weight: 2
        $x_3_3 = "\\Google\\Chrome\\User Data" wide //weight: 3
        $x_3_4 = "\\Microsoft\\Edge\\User Data" wide //weight: 3
        $x_3_5 = "\\Yandex\\YandexBrowser\\User Data" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_30_*) and 3 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_AK_2147945011_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AK!MTB"
        threat_id = "2147945011"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 33 c4 8b f8 0f 57 c0 0f 11 03 48 89 73 10 48 c7 43 18 0f 00 00 00 c6 03 00 c7 44 24 20 01 00 00 00 4c 8b 6c 24 48 4c 8b 7c 24 30 83 f8 0f 74 1a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_TMX_2147945109_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.TMX!MTB"
        threat_id = "2147945109"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 83 c0 10 31 d2 48 3b 95 f0 02 00 00 48 8d 95 f8 02 00 00 48 0f 41 ca 4c 8b 09 48 8d 8d}  //weight: 1, accuracy: High
        $x_1_2 = "pintest.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVB_2147946061_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVB!MTB"
        threat_id = "2147946061"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {63 75 72 6c 20 2d 2d 73 69 6c 65 6e 74 20 68 74 74 70 73 3a 2f 2f 66 69 6c 65 73 2e 63 61 74 62 6f 78 2e 6d 6f 65 2f [0-16] 20 2d 2d 6f 75 74 70 75 74 20 43 3a 5c 57 69 6e 64 6f 77 73 5c 54 65 6d 70 5c [0-16] 20 3e 6e 75 6c 20 32 3e 26 31}  //weight: 2, accuracy: Low
        $x_1_2 = {63 64 20 43 3a 5c 57 69 6e 64 6f 77 73 5c 54 65 6d 70 5c 20 26 26 20 [0-16] 2e 65 78 65 20 [0-16] 2e 73 79 73 20 3e 6e 75 6c 20 32 3e 26 31}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ZXU_2147946135_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ZXU!MTB"
        threat_id = "2147946135"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "! fud cat shit also fuck niggers frfrfr." ascii //weight: 6
        $x_5_2 = "0XYZAXAY" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHE_2147948854_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHE!MTB"
        threat_id = "2147948854"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {c7 45 f7 4d 1e 51 17 c7 45 fb 06 16 55 05 c7 45 ff 4c 45 47 16 c7 45 03 42 5a 13 54 c6 45 07 6c 0f 57 c0}  //weight: 10, accuracy: High
        $x_5_2 = {48 8d 4d 27 49 83 fa 0f 49 0f 47 c9 33 d2 48 8b c3 49 f7 f3 44 32 04 0a 48 8b c7 48 83 7f 18 0f 76}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHE_2147948854_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHE!MTB"
        threat_id = "2147948854"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {41 f7 e1 45 0f b6 c0 41 8b c1 c1 ea 03 8d 0c 52 c1 e1 02 2b c1 48 63 c8 0f be 14 39 41 03 d3 44 03 c2 41 81 e0}  //weight: 10, accuracy: High
        $x_5_2 = {48 63 d8 44 0f b6 54 1c 30 41 02 fa 40 0f b6 cf 0f b6 44 0c 30 88 44 1c 30 44 88 54 0c 30 44 0f b6 44 1c 30 4d 03 c2 41 0f b6 c0 44 0f b6 44 04 30 45 30 04 33 49 ff c3 49 81 fb}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHE_2147948854_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHE!MTB"
        threat_id = "2147948854"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "70"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 ba e5 59 29 8d 0f c6 6d 97 48 89 94 24 0e 02 00 00 48 ba 59 f0 95 59 ae 33 50 0c 48 89 94 24 16 02 00 00 48 ba b1 4d 2c 80 1d dd 70 c5 48 89 94 24 1e 02 00 00}  //weight: 20, accuracy: High
        $x_40_2 = {48 8b 54 24 58 48 89 50 18 48 8b 54 24 20 48 89 50 20 48 8b 49 10 48 89 c3}  //weight: 40, accuracy: High
        $x_10_3 = "main.deobfuscateShellcode" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SX_2147949163_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SX!MTB"
        threat_id = "2147949163"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 89 e5 48 81 ec ?? ?? ?? ?? 48 89 84 24 ?? ?? ?? ?? 48 8d 7c 24 28 48 8d 35 ?? ?? ?? ?? b9 ?? ?? ?? ?? f3 48 a5 48 8d 44 24 28 bb ?? ?? ?? ?? 48 89 d9}  //weight: 3, accuracy: Low
        $x_2_2 = {48 89 8c 24 f8 03 00 00 48 8d 8c 24 f0 03 00 00 48 89 8c 24 00 04 00 00 48 8d 94 24 f8 03 00 00 48 89 94 24 f0 03 00 00 48 8b 8c 24 f8 03 00 00 b8 ?? ?? ?? ?? ff d1}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SX_2147949163_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SX!MTB"
        threat_id = "2147949163"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\builds\\ioctl-injector.pdb" ascii //weight: 2
        $x_2_2 = ".?AV?$_Ref_count_obj2@Vc_injector@injector@@@std@@" ascii //weight: 2
        $x_1_3 = "ORELIA_TARGET" ascii //weight: 1
        $x_1_4 = "\\\\.\\Steam64" ascii //weight: 1
        $x_1_5 = "ORELIA_MODULE_LOG" ascii //weight: 1
        $x_1_6 = "graphics-hook64.dll" ascii //weight: 1
        $x_1_7 = "ORELIA_PRESENT_RVA" ascii //weight: 1
        $x_1_8 = "@ROB RUN.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GXB_2147949517_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GXB!MTB"
        threat_id = "2147949517"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {66 89 4c 24 28 80 f1 ?? 80 74 24 29 ?? 34 ?? c6 44 24 20 69 88 44 24 2a 48 8d 44 24 20 88 4c 24 28 0f 1f 44 00 00 49 ff c0 42 80 3c 00 00}  //weight: 10, accuracy: Low
        $x_5_2 = {37 80 74 24 ?? 38 80 74 24 ?? 39 80 74 24 ?? 3a 80 74 24 ?? 3b 80 74 24 ?? 3c 80 74 24}  //weight: 5, accuracy: Low
        $x_5_3 = {34 80 74 24 ?? 35 80 74 24 ?? 36 80 74 24 ?? 37 80 74 24 ?? 38}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_GXT_2147949645_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GXT!MTB"
        threat_id = "2147949645"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {80 74 24 21 33 80 74 24 22 34 80 74 24 23 35 80 74 24 24 36 80 74 24 25 37 80 74 24 26 38 80 74 24 27 39 66 89 4c 24 28 80 f1 3a 80 74 24 29 3b 34 3c c6 44 24 20 36 88 44 24 2a 48 8d 44 24 20 88 4c 24 28 0f 1f 44 00 00 49 ff c0 42 80 3c 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PCW_2147950393_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PCW!MTB"
        threat_id = "2147950393"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 f8 48 63 d0 48 8b 45 10 48 01 d0 0f b6 08 8b 45 f8 48 98 83 e0 03 48 89 c2 48 8d 05 29 a7 00 00 48 01 d0 0f b6 00 32 45 ff 89 c2 8b 45 f8 4c 63 c0 48 8b 45 10 4c 01 c0 31 ca 88 10 83 45 f8 01 8b 45 f8 3b 45 18 7c a8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PCO_2147950394_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PCO!MTB"
        threat_id = "2147950394"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 f8 48 63 d0 48 8b 45 10 48 01 d0 0f b6 08 8b 45 f8 48 98 83 e0 03 48 89 c2 48 8d 05 29 87 00 00 48 01 d0 0f b6 00 32 45 ff 89 c2 8b 45 f8 4c 63 c0 48 8b 45 10 4c 01 c0 31 ca 88 10 83 45 f8 01 8b 45 f8 3b 45 18 7c a8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_TRK_2147950830_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.TRK!MTB"
        threat_id = "2147950830"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 53 49 bb ac 69 9e 57 bc d8 8e 9a 57 48 bf b0 d7 2a b4 80 e3 bf 24 66 41 8b fb 49 f7 d3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NY_2147951209_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NY!MTB"
        threat_id = "2147951209"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {49 8b d6 48 03 db 48 89 06 4c 8b c3 48 89 6e ?? 48 8b c8 48 8b f8 e8 4b a6 02 00 33 c0 66 89 04 3b 48 8b 7c 24 20}  //weight: 2, accuracy: Low
        $x_1_2 = {48 03 db 4c 8b c3 48 c7 41 18 07 00 00 00 e8 9d a6 02 00 33 c0 66 89 04 33 48 83 c4 ?? 41 5e 5e 5d 5b}  //weight: 1, accuracy: Low
        $x_1_3 = "DLL injected" ascii //weight: 1
        $x_1_4 = "chrome_decrypt.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_NY_2147951209_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.NY!MTB"
        threat_id = "2147951209"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "Chrome_WidgetWin_1" ascii //weight: 1
        $x_1_2 = "--deadstar-morphed" ascii //weight: 1
        $x_1_3 = "Registry\\Machine\\System\\CurrentControlSet\\Services" ascii //weight: 1
        $x_1_4 = "ROOT\\CIMV2\\Security\\MicrosoftTpm" ascii //weight: 1
        $x_1_5 = "F1 start  /  F2 stop  ->  loot_dump.txt" ascii //weight: 1
        $x_1_6 = "security features disabled" ascii //weight: 1
        $x_5_7 = {44 00 3a 00 5c 00 50 00 52 00 4f 00 4a 00 45 00 43 00 54 00 53 00 5c 00 [0-111] 5c 00 78 00 36 00 34 00 5c 00 52 00 65 00 6c 00 65 00 61 00 73 00 65 00 5c 00 44 00 65 00 61 00 64 00 73 00 74 00 61 00 72 00 2e 00 70 00 64 00 62 00}  //weight: 5, accuracy: Low
        $x_5_8 = {44 3a 5c 50 52 4f 4a 45 43 54 53 5c [0-111] 5c 78 36 34 5c 52 65 6c 65 61 73 65 5c 44 65 61 64 73 74 61 72 2e 70 64 62}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 6 of ($x_1_*))) or
            ((2 of ($x_5_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_CB_2147951250_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CB!MTB"
        threat_id = "2147951250"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "NoxVMHandle.exe" ascii //weight: 1
        $x_2_2 = "Emulator Not Found !" ascii //weight: 2
        $x_2_3 = "DLL already exists. Attempting to inject." ascii //weight: 2
        $x_2_4 = "Injection failed." ascii //weight: 2
        $x_2_5 = "Injected Successfully." ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KAB_2147951276_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KAB!MTB"
        threat_id = "2147951276"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b c8 c1 e9 ?? 33 c8 44 8b d1 41 c1 e2 ?? 44 33 d1 41 69 c2 ?? ?? ?? ?? 44 03 c0 41 3b fe 0f 8c}  //weight: 20, accuracy: Low
        $x_10_2 = {41 8d 04 28 41 81 c4 ?? ?? ?? ?? 44 33 f8 ff c5 83 fd 02 0f 8c}  //weight: 10, accuracy: Low
        $x_5_3 = "C:\\Users\\pollo\\source\\repos\\Loader\\x64\\Release\\Loader.pdb" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CD_2147951368_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CD!MTB"
        threat_id = "2147951368"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "x64dbg" ascii //weight: 2
        $x_2_2 = "dnSpy" ascii //weight: 2
        $x_2_3 = "Ida Pro" ascii //weight: 2
        $x_2_4 = "OllyDbg" ascii //weight: 2
        $x_2_5 = "ProcessHacker" ascii //weight: 2
        $x_2_6 = "Wireshark" ascii //weight: 2
        $x_2_7 = "vboxservice" ascii //weight: 2
        $x_2_8 = "vboxtray" ascii //weight: 2
        $x_2_9 = "PayloadLength >" ascii //weight: 2
        $x_3_10 = "Emulator Not Found!" ascii //weight: 3
        $x_3_11 = "credentials.txt" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((9 of ($x_2_*))) or
            ((1 of ($x_3_*) and 8 of ($x_2_*))) or
            ((2 of ($x_3_*) and 6 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_AL_2147951441_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AL!MTB"
        threat_id = "2147951441"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 8b f1 49 8b d8 4c 8b e2 48 8b f9 45 33 ed 48 8b 49 10 48 be fe ff ff ff ff ff ff 7f 48 8b c6 48 2b c1 48 83 f8 16}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CE_2147952301_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CE!MTB"
        threat_id = "2147952301"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {66 0f 6f 0d ?? ?? ?? ?? f3 0f 6f 01 66 0f ef c8 f3 0f 7f 09 48 8d 49 ?? 49 2b d4 75}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CED_2147952690_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CED!MTB"
        threat_id = "2147952690"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {f3 0f 7f 08 48 8d 40 10 49 83 e9 01 75 e2}  //weight: 1, accuracy: High
        $x_1_2 = {48 8b cb 41 8b c7 be 01 00 00 00 80 31 11 48 03 ce 48 2b c6 75 f5 48 8b c3 49 8b cf 80 30 65 48 03 c6 48 2b ce}  //weight: 1, accuracy: High
        $x_1_3 = {6b eb 10 33 8b eb eb d0 10 03 10 20 eb eb 90 d8 10 eb 70 40 10 e3 10 cb 70 eb 10 a8 0b 8b eb cb}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Tedy_MKA_2147953342_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKA!MTB"
        threat_id = "2147953342"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {0f b6 05 51 34 00 00 c6 45 ff 6f 80 75 00 35 80 75 01 36 80 75 02 37 34 38 88 45 03 c7 44 24 28 01}  //weight: 15, accuracy: High
        $x_10_2 = {34 39 f2 0f 11 45 97 80 75 98 32 80 75 99 33 80 75 9a 34 80 75 9b 35 80 75 9c 36 80 75 9d 37 80 75 9e 38 88 45 9f}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KAC_2147954467_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KAC!MTB"
        threat_id = "2147954467"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 0f b6 00 48 83 c0 01 43 8d 0c 80 41 8d 0c c8 88 48 ff 4c 39 c8}  //weight: 20, accuracy: High
        $x_10_2 = {66 0f fc c0 66 0f db ca 66 0f fc c0 66 0f eb c1 0f 11 40 f0 48 39 c1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KAD_2147954469_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KAD!MTB"
        threat_id = "2147954469"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 0f b6 02 48 83 c2 01 43 8d 0c 80 41 8d 0c c8 88 4a ff 4c 39 d2}  //weight: 20, accuracy: High
        $x_10_2 = {66 0f fc c0 66 0f db ca 66 0f fc c0 66 0f eb c1 0f 11 41 f0 49 39 c8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKD_2147955011_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKD!MTB"
        threat_id = "2147955011"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {0f 28 44 24 ?? 0f 57 00 0f 29 44 24 ?? 0f 28 44 24 ?? 0f 57 40 10 31 f6 0f 29 44 24 ?? 0f 57 c0 0f 29 04 24 89 74 24}  //weight: 15, accuracy: Low
        $x_10_2 = {31 c9 89 5c ?? 24 89 d8 89 54 24 ?? 01 d0 0f 92 c1 89 c3 83 c3 ?? 83 d1 00 ba fe ff ff ff 39 da}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CF_2147955235_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CF!MTB"
        threat_id = "2147955235"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {49 89 d0 48 f7 e9 48 c1 fa 07 48 69 d2 ?? ?? ?? ?? 49 89 c9 48 29 d1 48 8d 91 ?? ?? ?? ?? 48 39 d3 0f 8d}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHG_2147955299_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHG!MTB"
        threat_id = "2147955299"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {49 83 c7 01 41 88 47 ff 41 0f be 0f 84 c9 75 ?? 4c 8d bc 24 50 02 00 00 48 8d 94 24 30 01 00 00 eb}  //weight: 20, accuracy: Low
        $x_30_2 = {48 8b 45 e8 48 01 c2 0f b6 45 e7 88 02 83 45 f8 ?? 8b 45 e0 d1 e8 39 45 f8 72}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAA_2147955939_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAA!MTB"
        threat_id = "2147955939"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {96 0f 01 00 00 10 00 00 63 6f 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60}  //weight: 10, accuracy: High
        $x_10_2 = {ac 2a 00 00 00 20 01 00 4d 13 00 00 00 74 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
        $x_10_3 = {20 ee 6f 00 00 50 01 00 a0 fc 54 00 00 88 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0}  //weight: 10, accuracy: High
        $x_10_4 = {98 01 00 00 00 40 71 00 0a 01 00 00 00 86 55 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LMF_2147955980_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LMF!MTB"
        threat_id = "2147955980"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4b 8b 5c 1c e0 48 8b 95 20 36 00 00 4c 8b 85 28 36 00 00 49 89 d2 48 b8 75 65 73 70 65 6d 6f 73 49 31 c2 4d 89 c1 48 b8 6d 6f 64 6e 61 72 6f 64 49 31 c1 48 b8 61 72 65 6e 65 67 79 6c 48 31 c2 48 b8 73 65 74 79 62 64 65 74 49 31 c0 48 89 d8 31 f6}  //weight: 10, accuracy: High
        $x_5_2 = {48 8d 04 40 48 c1 e0 04 49 8d 34 01 80 e1 01 0f b6 c9 48 29 8d 10 36 00 00 48 8b 8d 38 39 00 00 49 89 4c 01 d0 49 89 7c 01 d8 4d 89 44 01 e0 49 c7 44 01 e8 00 00 00 00 49 c7 44 01 f0 08 00 00 00 49 c7 44 01 f8 00 00 00 00 48 ff 85 18 36 00 00 4c 8b bd 78 39 00 00}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MCN_2147956067_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MCN!MTB"
        threat_id = "2147956067"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {43 72 79 70 74 2e 64 6c 6c 00 4c 6f 61 64 50 6f 77 65 72 50 6f 69 6e 74 48 6f 6f 6b 00 55 6e 4c 6f 61 64 50 6f 77 65 72 50 6f 69 6e 74 48 6f 6f 6b 00 5f 63 67 6f 5f 64 75 6d 6d 79 5f 65 78 70 6f 72 74 00 64 62 6b 46 43 61 6c 6c 57 72 61 70 70 65 72 41 64 64 72}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GXF_2147956199_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GXF!MTB"
        threat_id = "2147956199"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {f3 0f 6f 00 48 83 c0 10 66 0f 6f c8 66 0f fc c0 66 0f 71 d1 05 66 0f fc c0 66 0f db ca 66 0f fc c0 66 0f eb c1 0f 11 40 f0 49 39 c0}  //weight: 5, accuracy: High
        $x_5_2 = {48 89 c8 66 41 0f 6e c9 66 0f 70 c9 00 f3 0f 6f 00 48 83 c0 10 66 0f fc c1 0f 11 40 f0 49 39 c0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHI_2147956203_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHI!MTB"
        threat_id = "2147956203"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 c6 04 24 ?? 48 c1 e9 ?? 6b c9 ?? 29 c8 8d 4c 06 ?? 83 c0 ?? 89 4d 00 83 f8 ?? 0f}  //weight: 30, accuracy: Low
        $x_20_2 = {4e 8d 24 03 41 88 2a 48 8d 2c 13 41 88 0b 41 88 01 83 ff ?? 0f}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AMTB_2147956350_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy!AMTB"
        threat_id = "2147956350"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "http://154.198.50.76:8080" ascii //weight: 2
        $x_2_2 = "dusbng.res" ascii //weight: 2
        $x_1_3 = "SimpleActivityScheduleTimer_" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PGTD_2147956450_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PGTD!MTB"
        threat_id = "2147956450"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 14 10 8b 45 f8 83 e0 3f 89 c1 48 8d 05 ?? ?? ?? ?? 0f b6 04 01 89 d1 31 c1 8b 45 f8 48 8d 15 ?? ?? ?? ?? 88 0c 10 83 45 f8 01 8b 05 ?? ?? ?? ?? 39 45 f8 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PGTA_2147956681_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PGTA!MTB"
        threat_id = "2147956681"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 ca 45 33 c1 42 89 4c 9b 14 49 8d 53 06 41 8b c0 24 01 f6 d8 1b c9 81 e1 df b0 08 99 42 33 8c 9b 8c fc ff ff 4c 8b da 41 d1 e8 41 33 c8 89 0c 93 48 81 fa e0 04 00 00 0f 82}  //weight: 5, accuracy: High
        $x_10_2 = {4e 45 58 2d 53 48 41 44 4f 57 2d 50 52 4f 54 00 4d 55 54 41 54 45 44 2d 49 44 45 4e 54 49 54 59}  //weight: 10, accuracy: High
        $x_4_3 = "cmd.exe /c \"timeout /t 1 && del /f /q \"" ascii //weight: 4
        $x_2_4 = "httpdebuggerui.exe" ascii //weight: 2
        $x_2_5 = "wireshark.exe" ascii //weight: 2
        $x_3_6 = "ollydbg.exe" ascii //weight: 3
        $x_3_7 = "ida.exe" ascii //weight: 3
        $x_3_8 = "x64dbg.exe" ascii //weight: 3
        $x_1_9 = "procmon.exe" ascii //weight: 1
        $x_1_10 = "fiddler.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 3 of ($x_3_*) and 2 of ($x_2_*) and 2 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*) and 2 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_5_*) and 3 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_5_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*) and 2 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_ATR_2147956867_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATR!MTB"
        threat_id = "2147956867"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {23 00 0b 02 0e 2c 00 4e 10 00 00 6c 1a 00}  //weight: 10, accuracy: High
        $x_5_2 = {4c 88 c4 01 00 90 2b 01 00 8a c4 01 00 0a}  //weight: 5, accuracy: High
        $x_3_3 = {20 f0 02 00 06 00 00 00 94 c4 01}  //weight: 3, accuracy: High
        $x_2_4 = {44 e3 16 01 00 90 14 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAB_2147956902_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAB!MTB"
        threat_id = "2147956902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {40 00 00 40 2e 69 64 61 74 61 00 00 00 20 00 00 00 60 13 00 00 02}  //weight: 10, accuracy: High
        $x_10_2 = {2e 72 73 72 63 00 00 00 00 3e 00 00 00 80 13 00 00 3e 00 00 00 b6 0f}  //weight: 10, accuracy: High
        $x_10_3 = {40 2e 74 68 65 6d 69 64 61 00 c0 76 00 00 c0 13 00 00 00 00 00 00 f4 0f}  //weight: 10, accuracy: High
        $x_10_4 = {2e 62 6f 6f 74 00 00 00 00 de 46 00 00 80 8a 00 00 de 46 00 00 f4 0f}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAB_2147956902_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAB!MTB"
        threat_id = "2147956902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.runSilent" ascii //weight: 1
        $x_1_2 = "main.xd" ascii //weight: 1
        $x_1_3 = "CreateKeyExW" ascii //weight: 1
        $x_1_4 = "RegDeleteValueW" ascii //weight: 1
        $x_1_5 = "-ExecutionPolicyexe" ascii //weight: 1
        $x_1_6 = "GetTempPath" ascii //weight: 1
        $x_1_7 = "powershell.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAB_2147956902_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAB!MTB"
        threat_id = "2147956902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "A9Awtmet2DxcfoMShSMxxkstjU5" ascii //weight: 1
        $x_1_2 = "AKO46LOK06Z2TWzn681BytoUTg2" ascii //weight: 1
        $x_1_3 = "AQPKuE0hKWHK0IxsBqbdBHGNk" ascii //weight: 1
        $x_1_4 = "DllRegisterServer" ascii //weight: 1
        $x_1_5 = "MzYdwDxGjj" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKE_2147957103_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKE!MTB"
        threat_id = "2147957103"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {f0 08 17 00 3a 00 00 00 68 1c 17 00 b4}  //weight: 15, accuracy: High
        $x_10_2 = {03 00 56 00 4d 00 50 00 3c 61 73 73 65 6d}  //weight: 10, accuracy: High
        $x_5_3 = {a0 13 00 00 e0 05 00 00 98 13 00 00 04}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {41 0f b6 08 48 33 c1 41 02 c9 80 e1}  //weight: 6, accuracy: High
        $x_4_2 = {48 8b d0 0f b6 c9 48 d3 c2 48 33 c2}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {4c 0f 47 44 24 ?? 4c 8b 4c 24 ?? 49 ff c1 4c 89 7c 24 ?? 48 8b d0 48 8b ce}  //weight: 8, accuracy: Low
        $x_2_2 = "zetrexoa-create" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {42 0f b6 0c 10 32 08 48 8d 44 15 ca 48 83 c2 ?? 88 4c 15 b5}  //weight: 11, accuracy: Low
        $x_9_2 = {88 04 19 42 0f b6 04 01 32 41 ?? 88 44 19 ?? 42 0f b6 04 11}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {8b c6 f7 75 1c 8d 4d 08 52 e8 ?? ?? ?? ?? 8a 08 8d 04 1e 8a 14 07 32 d1 46 3b 75 24 88 10}  //weight: 9, accuracy: Low
        $x_11_2 = {8d 75 e4 34 aa 88 45 e0 ff 75 e0 8b cf 6a ?? e8 ?? ?? ?? ?? 46 8a 06 84 c0}  //weight: 11, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {45 03 c1 44 33 ca 41 c1 c9 ?? 03 d3 f7 d2 c1 cb ?? 41 33 d8 41 8b ca 8a c3 32 c2 41 32 c1 41 32 c0 42 30 04 29 45 03 d6}  //weight: 12, accuracy: Low
        $x_8_2 = {80 74 04 30 ?? 49 03 c7 48 83 f8}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {8b c7 ff c7 48 8d 49 ?? 83 e0 07 0f b6 04 10 30 41 ff 41 3b f9 72}  //weight: 15, accuracy: Low
        $x_5_2 = "3AD05575-8857-4850-9277-11B85BDB8E09" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4c 0f af f2 49 31 de c4 c3 fb f0 c5 ?? 48 0f af c2 4c 01 f7}  //weight: 10, accuracy: Low
        $x_2_2 = {41 8b 44 24 ?? 89 df 48 01 f7 83 c3}  //weight: 2, accuracy: Low
        $x_8_3 = {41 0f b7 4d 14 48 8d 04 0f 8b 54 0f ?? 39 da 77}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {48 89 c0 81 c2 ?? ?? ?? 00 49 c7 c3 ?? ?? ?? ?? 31 45 af 48 33 4d f5 48 89 4d e5}  //weight: 11, accuracy: Low
        $x_9_2 = {8b 4d 9e 48 89 4d ee 4c 89 4d ed 4c 33 55 f1 89 c9 49 01 d0 48 8b 4d eb 4c 2b 45 e4 89 d1 48 89 45 a2 48 01 c0 4d 89 e9}  //weight: 9, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {49 63 c0 41 ff c0 8b 4c 84 70 31 4c 94 40 48 ff c2 48 83 fa}  //weight: 6, accuracy: High
        $x_4_2 = {0f b6 02 42 0f b6 0c 0a 42 32 0c 12 88 0a 42 88 04 12 48 8d 52 ?? 49 83 e8}  //weight: 4, accuracy: Low
        $x_10_3 = "bloxholder.com" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_16_1 = {48 2b c8 0f b6 44 0c 30 43 32 04 10 41 88 00 4c 3b ce}  //weight: 16, accuracy: High
        $x_4_2 = "bypass\\bypass-agent_2\\workspace\\ssvagent_multi_xor_" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_10
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {01 d0 0f be 51 ?? 01 d0 41 31 c0 4c 39 c9}  //weight: 2, accuracy: Low
        $x_8_2 = "N5zhang12encyptionAlgILy64EEE" ascii //weight: 8
        $x_10_3 = "N5zhang13desEncryptionE" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_11
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {0f b6 c1 0f b7 0a 44 33 d0 45 69 d2 ?? ?? ?? ?? 66 85 c9 75}  //weight: 7, accuracy: Low
        $x_9_2 = {32 c1 41 88 04 10 48 ff c2 48 ff cf 75}  //weight: 9, accuracy: High
        $x_4_3 = {41 0f be 00 0f b6 c9 66 83 f8 ?? 66 41 89 01 41 0f 44 ce 49 ff c0 49 ff c3 ff c2 49 83 c1 ?? 45 38 28 75}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARR_2147957105_12
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARR!MTB"
        threat_id = "2147957105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "Falha ao baixar payload do SquareWeb" ascii //weight: 4
        $x_6_2 = "[*] Baixando payload bin" ascii //weight: 6
        $x_10_3 = "[+] Process Hollowing conclu" ascii //weight: 10
        $x_8_4 = "ria no processo alvo..." ascii //weight: 8
        $x_2_5 = "[*] Payload baixado: %zu bytes" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHJ_2147957501_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHJ!MTB"
        threat_id = "2147957501"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 2e 0f 1f 84 ?? ?? ?? ?? ?? b8 ?? ?? ?? ?? f6 22 88 02 48 8d 36 48 87 f6 48 89 f6 48 8d 36}  //weight: 30, accuracy: Low
        $x_20_2 = {4c 89 c8 0f 1f 84 ?? ?? ?? ?? ?? 80 30 ?? 41 54 4d 89 e4 41 5c 48 83 c0 ?? 48 39 c1 75 ?? 4c 89 ca}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_OKQ_2147957694_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.OKQ!MTB"
        threat_id = "2147957694"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 f8 48 8d 52 01 0f b6 4c 3c 30 8d 04 31 0f b6 f0 0f b6 44 34 ?? 88 44 3c 30 88 4c 34 30 0f b6 44 3c 30 03 c1 0f b6 c0 0f b6 4c 04 30 30 4a ff 49 83 e8 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MK_2147957822_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MK!MTB"
        threat_id = "2147957822"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {ba 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 c1 48 8b 05 ?? ?? ?? ?? ff d0 b9 00 00 00 00 48 8b 05}  //weight: 20, accuracy: Low
        $x_15_2 = "C:\\Windows \\System32\\KDECO.bat" ascii //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ABT_2147958401_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ABT!MTB"
        threat_id = "2147958401"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 3b c8 48 8d 52 01 b8 ?? ?? ?? ?? 41 0f 43 c1 ff c1 32 44 32 ?? 88 44 3a ?? 3b cb 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_FBK_2147958733_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.FBK!MTB"
        threat_id = "2147958733"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b d0 c1 ea ?? 33 d0 69 d2 ?? ?? ?? ?? 03 d1 89 54 8b ?? 8b c2 48 ff c1 48 81 f9}  //weight: 2, accuracy: Low
        $x_2_2 = "VMware" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AC_2147958924_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AC!AMTB"
        threat_id = "2147958924"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cmd.exe /c start %TARGETOSDRIVE%\\Recovery\\OEM\\" ascii //weight: 1
        $x_1_2 = "DisableRealtimeMonitoring" ascii //weight: 1
        $x_1_3 = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\RecoveryEnvironment" ascii //weight: 1
        $x_1_4 = "DELETEME" ascii //weight: 1
        $x_1_5 = "%TARGETOSDRIVE%\\windows\\system32\\config\\SOFTWARE" ascii //weight: 1
        $x_1_6 = "SerialCheckor.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXA_2147959146_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXA!MTB"
        threat_id = "2147959146"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b c8 f3 0f 7f 85 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 8b 0d ?? ?? ?? ?? 41 b9 02 00 00 00 41 b0 ff 33 d2 ff 15}  //weight: 20, accuracy: Low
        $x_10_2 = {48 89 45 00 48 8b 45 00 48 89 45 ?? 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 45 00 48 8b 45 00 48 89 45 ?? 4c 89 65 00 48 8b 45 00 48 89 45 ?? 48 8d 45 ?? c5 fe 6f 45 ?? c5 fd ef 4d ?? c5 fd 7f 4d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKA_2147959407_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKA!MTB"
        threat_id = "2147959407"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 54 24 20 8b 54 24 20 69 d2 ?? ?? ?? ?? 44 8b 44 24 20 ff 44 24 20 81 c2 ?? ?? ?? ?? 31 d1 8b 54 24 20 85 d2}  //weight: 20, accuracy: Low
        $x_10_2 = "REMUS LOG" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKA_2147959407_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKA!MTB"
        threat_id = "2147959407"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 0f b6 08 4d 8d 40 01 c1 ca 0d 8d 04 11 80 e9 61 80 f9 19 8d 50 e0 0f 47 d0 66 44 03 d3}  //weight: 20, accuracy: High
        $x_10_2 = {ff c1 4c 8d 4d a0 8b c1 4c 8d 45 a0 48 c1 e0 04 4c 03 c8 48 8b c2 48 c1 e0 04 4c 03 c0 49 8b 01 49 39 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKA_2147959407_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKA!MTB"
        threat_id = "2147959407"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {f3 0f 6f 03 66 0f ef 00 48 83 c3 10 48 83 c0 10 0f 11 43 f0 4c 39 fb}  //weight: 10, accuracy: High
        $x_8_2 = {41 0f b6 54 05 00 41 30 14 06 48 83 c0 01 48 3b 84 24 d8 00 00 00}  //weight: 8, accuracy: High
        $x_7_3 = {b9 20 00 00 00 89 d8 f3 aa b9 0c 00 00 00 48 8b 7c 24 30 f3 aa b9 20 00 00 00 48 89 ef f3 aa b9 0c 00 00 00 48 8b 7c 24 28 f3 aa b9 20 00 00 00 4c 89 e7 f3 aa b9 0c 00 00 00 48 8d 7c 24 60 f3 aa}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKA_2147959407_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKA!MTB"
        threat_id = "2147959407"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "L8mR4T--v4_stable" ascii //weight: 6
        $x_5_2 = "act=recive_message" ascii //weight: 5
        $x_4_3 = "api/get_key.php" ascii //weight: 4
        $x_3_4 = "TeslaBrowser/5.5" ascii //weight: 3
        $x_2_5 = "Starting exfiltration for BotID: %s to C2: %s" ascii //weight: 2
        $x_1_6 = "Attempting RunPE injection into: %ws" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_DB_2147959858_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.DB!MTB"
        threat_id = "2147959858"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {49 63 c8 48 8d 14 24 48 03 d1 41 ff c3 0f b6 0a 41 88 0a 44 88 0a 45 02 0a 41 0f b6 c9 0f b6 14 0c 32 14 33 88 13 48 ff c3 49 63 cb 48 3b cd 72}  //weight: 10, accuracy: High
        $x_1_2 = "ProgramData\\hwid.dat" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXC_2147959876_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXC!MTB"
        threat_id = "2147959876"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8d 50 ff 44 0f b6 44 08 ff 83 e2 ?? 44 32 04 3a 41 80 f0 ?? 44 88 44 04 ?? ?? ?? ?? ?? 74 1c 0f b6 14 08 41 89 c0 41 83 e0 ?? 41 32 14 38 80 f2}  //weight: 20, accuracy: Low
        $x_10_2 = {44 8d 40 ff 41 83 e0 ?? 44 0f b6 4c 08 ?? 44 0f b6 14 08 45 32 0c 38 41 80 f1 ?? 44 88 4c 10 ?? 41 89 c0 41 83 e0 ?? 45 32 14 38 41 80 f2 ?? 44 88 14 10}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GZD_2147959968_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GZD!MTB"
        threat_id = "2147959968"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {f3 41 0f 5c f5 f3 41 0f 5c fc f3 45 0f 5c c6 b9 53 00 00 00 44 0f 28 fe 44 0f 28 de 44 0f 28 cf 45 0f 28 d0 ff 15 ?? ?? ?? ?? 66 85 c0 79 ?? 41 0f 28 f5 f3 45 0f 58 f0 f3 44 0f 58 e7 f3 41 0f 58 f7 45 0f 28 c6 45 0f 28 d6 41 0f 28 fc 44 0f 28 cf 44 0f 28 de b9 41 00 00 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CL_2147960333_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CL!MTB"
        threat_id = "2147960333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Fiddler" ascii //weight: 2
        $x_2_2 = "dnSpy" ascii //weight: 2
        $x_2_3 = "BinaryNinja" ascii //weight: 2
        $x_2_4 = "Ida Pro" ascii //weight: 2
        $x_2_5 = "ollydbg.exe" ascii //weight: 2
        $x_2_6 = "x64dbg.exe" ascii //weight: 2
        $x_2_7 = "Vmtoolsd.exe" ascii //weight: 2
        $x_2_8 = "vboxtray.exe" ascii //weight: 2
        $x_2_9 = "Debugger detected!" ascii //weight: 2
        $x_2_10 = "joeboxcontrol.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CM_2147960334_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CM!MTB"
        threat_id = "2147960334"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 8b c3 48 8b d6 48 8b cf ff 15}  //weight: 5, accuracy: High
        $x_5_2 = {45 33 c9 45 33 c0 ba 00 00 00 40 49 8b cf ff 15}  //weight: 5, accuracy: High
        $x_5_3 = {48 8b cf ff 15}  //weight: 5, accuracy: High
        $x_5_4 = {48 8d 4c 24 ?? ff 15}  //weight: 5, accuracy: Low
        $x_1_5 = "runas" wide //weight: 1
        $x_1_6 = "msiexec.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_POTN_2147960409_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.POTN!MTB"
        threat_id = "2147960409"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "[Hollow] Starting hollowing..." ascii //weight: 5
        $x_5_2 = {53 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 73 00 76 00 63 00 68 00 6f 00 73 00 74 00 2e 00 65 00 78 00 65 00 20 00 2d 00 6b 00 20 00 6e 00 65 00 74 00 73 00 76 00 63 00 73 00 00 00 00 00 6e 00 6f 00 74 00 65 00 70 00 61 00 64 00 2e 00 65 00 78 00 65 00 00 00 4d 5a}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXE_2147960462_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXE!MTB"
        threat_id = "2147960462"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {42 0f 10 14 00 0f 57 d0 f3 42 0f 6f 5c 00 ?? 66 0f ef d9 42 0f 11 14 00 f3 42 0f 7f 5c 00 ?? 49 83 c0 ?? 4c 39 c2 75 d8}  //weight: 15, accuracy: Low
        $x_10_2 = {66 41 0f 7e ca 44 89 d6 41 c1 ea ?? 45 32 14 08 c1 ee ?? 4d 8d 48 ?? 41 bb ?? ?? ?? ?? 49 83 f9}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXF_2147960463_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXF!MTB"
        threat_id = "2147960463"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8d 51 ff 44 0f b6 84 0c 9f 01 00 00 83 e2 06 44 32 44 14 20 41 80 f0 aa 44 88 44 01 ff 48 83 f9 17 74 72 0f b6 94 0c a0 01 00 00 41 89 c8 41 83 e0 07 42 32 54 04 20 80 f2 aa 88 14 01 48 83 c1 02 eb bd}  //weight: 20, accuracy: High
        $x_10_2 = {44 0f b6 8c 15 00 d2 3c 00 44 8d 52 0f 85 d2 44 0f 49 d2 41 83 e2 f0 41 89 d3 45 29 d3 46 0f b6 94 1d 90 d1 3c 00 45 0f b6 c0 4d 01 c8 4d 01 d0 45 0f b6 d0 46 0f b6 9c 15 00 d2 3c 00 44 88 9c 15 00 d2 3c 00 46 88 8c 15 00 d2 3c 00 48 ff c2 48 81 fa 00 01 00 00 75 a7}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVL_2147960536_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVL!MTB"
        threat_id = "2147960536"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8d 14 01 83 e2 07 0f b6 14 13 30 50 01 48 83 c0 01 4c 39 d0 75 e9 4c 89 c9 4c 89 44 24 20 4c 89 c2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AMT_2147960541_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AMT!MTB"
        threat_id = "2147960541"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {68 74 74 70 3a 2f 2f 36 32 2e 36 30 2e 32 32 36 2e 32 34 38 3a 35 35 35 33 2f [0-15] 2e 65 78 65}  //weight: 5, accuracy: Low
        $x_1_2 = "dodpp.exe" ascii //weight: 1
        $x_1_3 = "Adding directories to Windows Defender exclusion list" ascii //weight: 1
        $x_1_4 = "Skipping exclusion for random folder" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVM_2147960549_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVM!MTB"
        threat_id = "2147960549"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 14 0a 41 88 14 08 01 c6 81 fe ff 00 00 00 0f 8e}  //weight: 1, accuracy: High
        $x_1_2 = {31 c0 0f b6 d0 0f b6 94 14 00 01 00 00 41 30 14 06 48 83 c0 01 4c 39 f8 72 e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVM_2147960549_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVM!MTB"
        threat_id = "2147960549"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8d 48 04 83 e1 07 41 0f b6 0c 0b 32 4c 06 04 41 88 0c 01 48 83 c0 01 4c 39 c0 75 e4}  //weight: 2, accuracy: High
        $x_2_2 = {73 f5 e4 f3 9d 42 ec 6f e8 b4 86 54 7b 81 85 17 60 61 63 d8 f6 bd 9c 66 86 60 c0 8e ba 73 fe e4 9f 65 b2 87 85 b4 31 48 7d 10 75 d9 56 ab 3c 52}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Tedy_SXG_2147960935_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXG!MTB"
        threat_id = "2147960935"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 89 44 24 20 41 b9 10 00 00 00 4c 8d 45 ?? ba 04 61 40 9c 48 8b}  //weight: 20, accuracy: Low
        $x_10_2 = {24 30 c7 44 24 28 80 00 00 00 c7 44 24 20 03 00 00 00 45 33 c9 45 33 c0 ba 00 00 00 c0 48 8d 0d ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 8b ?? 0f 57 c0}  //weight: 10, accuracy: Low
        $x_2_3 = "\\\\.\\WinMsrDev" ascii //weight: 2
        $x_2_4 = "Driver is already loaded" ascii //weight: 2
        $x_2_5 = "\\ntoskrnl.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAC_2147960976_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAC!MTB"
        threat_id = "2147960976"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {e8 d9 00 00 00 48 8d 58 fb 51 52 41 50 41 51 48 83 ec 28 48 c7 c0 60 00 00 00 65 48 8b 38 48 8b 7f 18 48 8b 7f 20 48 8b 7f 20 48 8b 83 13 01 00 00 48 01 f8 ff d0 48 89 83 13 01 00 00 48 8b 83 1b 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAC_2147960976_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAC!MTB"
        threat_id = "2147960976"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {06 85 dd f1 ec 53 88 cb 6d 12 2d a9 34 92 5d d3 cd ed 41 93 39 c8 ed 68 6e 46 e9 cb 2d 36 a4 02 d0 ad c5 88 bf 3d 92 26 a5 5a 3d 92 76 e0 dd d8 ed 5b d9 a2 43 40 68 c1 d7 d9 c9 74 04 22 8f 03 b5 c9 68 ee 57 ea dc 2c ff 7d c7 ae e6 3c da 4a 15 d2 3a 1f 54 df 2d d1 11 91 61 31 93 7a ee cb}  //weight: 2, accuracy: High
        $x_2_2 = {56 90 3c ad 52 54 65 2f 60 c0 c6 1d b1 42 34 53 68 2a 8f 17 89 6e 89 07 a8 88 79 5b cd e9 d7 0d 1f ad e7 96 17 e9 9e 94 d7 43 a9 99 07 93 57 f4 10 81 f2 f8 e2 e7 08 7b 89 3e f1 b6 c2 90 ec 4f 17 31 a9 91 f9 9e d7 89 2b dc 3b 13 54 da 33 88 a2 e4 80 3c 6c 3d 8f ed ab c2 38 11 0c bc 52 f5}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CN_2147961053_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CN!MTB"
        threat_id = "2147961053"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 33 c4 48 89 85 ?? ?? ?? ?? 48 8d 4d ?? ff 15 ?? ?? ?? ?? c7 45 ?? 40 00 00 00 48 8d 4d ?? ff 15 ?? ?? ?? ?? 33 d2 48 8d 4d ?? ff 15 ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? ba 01 00 00 00 33 c9 ff 15}  //weight: 5, accuracy: Low
        $x_5_2 = {40 04 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 ?? 48 8d 85 ?? ?? ?? ?? 48 89 45 ?? 48 89 75 ?? c7 45 ?? 01 00 00 00 48 8d 4d ?? ff 15}  //weight: 5, accuracy: Low
        $x_1_3 = "runas" wide //weight: 1
        $x_1_4 = "msiexec.exe" wide //weight: 1
        $x_1_5 = "Global\\{" wide //weight: 1
        $x_1_6 = "C:\\Windows\\SYSTEM32\\*" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ABR_2147961076_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ABR!MTB"
        threat_id = "2147961076"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {69 c0 6d 4e c6 41 05 39 30 00 00 89 c2 c1 ea 10 41 30 14 08 48 ff c1}  //weight: 5, accuracy: High
        $x_1_2 = "sandboxmalwarevirussampletestanalysis" ascii //weight: 1
        $x_1_3 = "virtualvbox" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKB_2147961196_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKB!MTB"
        threat_id = "2147961196"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 4c 24 2c 48 63 c9 ff 44 24 2c 8b 54 24 2c 69 d2 b1 ec ff ff 66 33 54 4c 30 66 89 54 4c 30 8b 4c 24 2c 83 f9 0c}  //weight: 20, accuracy: High
        $x_10_2 = {8b 44 24 30 ff 44 24 30 8b 44 24 30 69 c0 b6 7d 6d dc 31 c2 8b 44 24 30 85 c0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKB_2147961196_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKB!MTB"
        threat_id = "2147961196"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8d 5a 01 48 89 c6 48 c1 e0 04 48 8d 3c 04 48 8b 3c d7 4c 8d 04 16 4d 8d 40 01 49 0f af f8 48 01 f9 48 89 f0 48 89 da}  //weight: 20, accuracy: High
        $x_15_2 = {4c 8d 04 b6 4e 8d 84 c4 90 04 00 00 4c 8d 0c 80 4e 8d 0c 48 49 01 f9 4d 89 0c c0 48 ff c0}  //weight: 15, accuracy: High
        $x_10_3 = {41 83 f2 55 44 88 14 18 66 90}  //weight: 10, accuracy: High
        $x_5_4 = "grow.com0" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKB_2147961196_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKB!MTB"
        threat_id = "2147961196"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "\"title\":\"Sofia Stealer V3 - New Victim\"," ascii //weight: 6
        $x_5_2 = "sofia_debug.log" ascii //weight: 5
        $x_4_3 = "DiscordTokens.txt" ascii //weight: 4
        $x_3_4 = "RobloxCookies.txt" ascii //weight: 3
        $x_2_5 = "CreditCards.txt" ascii //weight: 2
        $x_1_6 = "[*] Attempting UAC Bypass via fodhelper..." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAD_2147961312_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAD!MTB"
        threat_id = "2147961312"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {88 44 24 26 0f b6 44 24 27 c1 e0 04 0f b6 4c 24 26 09 c8 48 8b 4c 24 40 8b 54 24 28 88 04 11 8b 44 24 28 83 c0 01 89 44 24 28 eb}  //weight: 4, accuracy: High
        $x_1_2 = "_payload_init" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAD_2147961312_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAD!MTB"
        threat_id = "2147961312"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8d 54 24 20 c7 44 24 20 30 01 00 00 48 8b cf ff 15 ec 8c 01 00 85 c0 74 37 48 83 7b 18 0f 48 8b cb 76 03 48 8b 0b 48 8d 54 24 4c ff 15 88 93 01 00 85 c0 74 14 48 8d 54 24 20 48 8b cf ff 15 ee 8c 01 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAD_2147961312_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAD!MTB"
        threat_id = "2147961312"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {e8 d9 00 00 00 48 8d 58 fb 51 52 41 50 41 51 48 83 ec 28 48 c7 c0 60 00 00 00 65 48 8b 38 48 8b 7f 18 48 8b 7f 20 48 8b 7f 20 48 8b 83 13 01 00 00 48 01 f8 ff d0 48 89 83 13 01 00 00 48 8b 83 1b 01 00 00 48 01 f8 ff d0 48 89 83 1b 01 00 00 48 8b 8b eb 00 00 00 48 01 f9 48 89 ca 48 8b 83 fb 00 00 00 48 01 f8 ff d0 4c 8b 83 1b 01 00 00 48 8b 93 13 01 00 00 48 8b 8b eb 00 00 00 48 01 f9 48 8b 83 03 01 00 00 48 01 f8 ff d0 48 31 d2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PGTY_2147961472_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PGTY!MTB"
        threat_id = "2147961472"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {69 00 70 00 22 00 3a 00 22 00 68 00 74 74 70 00 3a 00 2f 00 2f 00 36 00 34 00 2e 00 31 00 39 00 30 00 2e 00 31 00 31 00 33 00 2e 00 35 00 2f 00 22 00 2c 00 22 00 70 00 6f 00 72 00 74 00 22 00 3a 00 33 00 33 00 30 00 38 00 7d 00 2c 00 22 00 64 00 65 00 70 00 6c 00 6f 00 79 00 50 00 61 00 74 00 68 00 22 00 3a 00 7b 00 22 00 66 00 6f 00 6c 00 64 00 65 00 72 00 22 00 3a 00 22 00 22 00 2c 00 22 00 73 00 75 00 62 00 66 00 6f 00 6c 00 64 00 65 00 72 00 22 00 3a 00 22 00 22 00 2c 00 22 00 66 00 69 00 6c 00 65 00 6e 00 61 00 6d 00 65 00 22 00 3a 00 22 00 [0-15] 2e 00 65 00 78 00 65 00 22 00 7d 00 2c 00 22 00 6d 00 75 00 74 00 65 00 78 00 22 00 3a 00 22 00 22 00 2c 00 22 00 75 00 61 00 63 00 45 00 6e 00 61 00 62 00 6c 00 65 00 64 00}  //weight: 5, accuracy: Low
        $x_5_2 = {69 70 22 3a 22 68 74 74 70 3a 2f 2f 36 34 2e 31 39 30 2e 31 31 33 2e 35 2f 22 2c 22 70 6f 72 74 22 3a 33 33 30 38 7d 2c 22 64 65 70 6c 6f 79 50 61 74 68 22 3a 7b 22 66 6f 6c 64 65 72 22 3a 22 22 2c 22 73 75 62 66 6f 6c 64 65 72 22 3a 22 22 2c 22 66 69 6c 65 6e 61 6d 65 22 3a 22 [0-15] 2e 65 78 65 22 7d 2c 22 6d 75 74 65 78 22 3a 22 22 2c 22 75 61 63 45 6e 61 62 6c 65 64}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Tedy_AHM_2147961566_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHM!MTB"
        threat_id = "2147961566"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {02 d2 41 0f b6 c0 2a c2 04 ?? 43 32 84 29 ?? ?? ?? ?? ?? 88 04 09 41 ff c0 4d 8d 49 ?? 41 83 f8 ?? 72}  //weight: 30, accuracy: Low
        $x_20_2 = {48 0f 47 45 c0 c6 40 08 65 48 8d 45 c0 48 83 7d d8 0f 48 0f 47 45 c0 c6 40 09 65 48 8d 45 c0 48 83 7d d8 0f}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKF_2147961572_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKF!MTB"
        threat_id = "2147961572"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "53"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "naccessKeyname.dll" ascii //weight: 20
        $x_15_2 = "User.txtClipboard.txtProcesses.txtPID" ascii //weight: 15
        $x_10_3 = "Bookmarks.txtDownloads.txt" ascii //weight: 10
        $x_5_4 = "dscreenshotlogfile" ascii //weight: 5
        $x_3_5 = "Victim: <code>" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LMO_2147961621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LMO!MTB"
        threat_id = "2147961621"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "chgwszumatqedvykjpnbrx" ascii //weight: 1
        $x_2_2 = "dcxsuqgjarmtevpnzkfwhb" ascii //weight: 2
        $x_3_3 = "dhvukjrqeacmypbngtwfsz" ascii //weight: 3
        $x_4_4 = "dkybgwpzvsnumxhrtafqjc" ascii //weight: 4
        $x_5_5 = "pvksgxtznurcbahemfqjwy" ascii //weight: 5
        $x_6_6 = "tvdgcpskhqyrmezbjnwaxu" ascii //weight: 6
        $x_7_7 = "vjatfyekwgnqburdspxzhm" ascii //weight: 7
        $x_8_8 = "wzkbqxgepyrhtcvnaufmjd" ascii //weight: 8
        $x_9_9 = "ykeadpbunrxczqvgwshjmt" ascii //weight: 9
        $x_10_10 = "ywtdskfnqaxergujmpvcbh" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LMP_2147961627_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LMP!MTB"
        threat_id = "2147961627"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "105"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "C A Sui wallet" ascii //weight: 1
        $x_2_2 = "Braavos: Bitcoin" ascii //weight: 2
        $x_3_3 = "Coinbase Wallet extension" ascii //weight: 3
        $x_4_4 = "Leap Wallet" ascii //weight: 4
        $x_5_5 = "Compass Wallet for Sei" ascii //weight: 5
        $x_6_6 = "Fractal Wallet" ascii //weight: 6
        $x_7_7 = "Station Wallet" ascii //weight: 7
        $x_8_8 = "D:\\Program Files\\Monero GUI Wallet" ascii //weight: 8
        $x_9_9 = "C:\\Program Files\\Monero GUI Wallet" ascii //weight: 9
        $x_10_10 = "] 360 Sandbox detected" ascii //weight: 10
        $x_11_11 = "[+] Clipboard content set successfully." ascii //weight: 11
        $x_12_12 = "[-] Failed to set clipboard content." ascii //weight: 12
        $x_13_13 = "[+] RunShellcode" ascii //weight: 13
        $x_14_14 = "[+] MainloopCommand_BlueScreen" ascii //weight: 14
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PGD_2147961755_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PGD!MTB"
        threat_id = "2147961755"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "WyvernInject" ascii //weight: 3
        $x_1_2 = "CryptGenRandom" ascii //weight: 1
        $x_1_3 = "CertFreeCertificateContext" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHD_2147961827_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHD!MTB"
        threat_id = "2147961827"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "main.webratService" ascii //weight: 10
        $x_20_2 = "main.addSelfToExclusions" ascii //weight: 20
        $x_30_3 = "main.isAggressiveAlreadyInstalled" ascii //weight: 30
        $x_40_4 = "main.hideSelfFiles" ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKG_2147961852_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKG!MTB"
        threat_id = "2147961852"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "schtasks /Delete /TN \"Acc\" /F >nul 2>&1" ascii //weight: 20
        $x_15_2 = "schtasks /Create /TN \"Acc\" /SC ONLOGON /RU \"INTERACTIVE\" /RL HIGHEST /TR \"C:\\Acc.exe\" /F >nul 2>&1" ascii //weight: 15
        $x_15_3 = "schtasks /Create /TN \"Acc\" /SC ONSTART /RU SYSTEM /RL HIGHEST /TR \"C:\\Acc.exe\" /F >nul 2>&1" ascii //weight: 15
        $x_10_4 = "sc delete Acc >nul 2>&1" ascii //weight: 10
        $x_10_5 = "sc delete acc >nul 2>&1" ascii //weight: 10
        $x_5_6 = "1NVHDA001" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_15_*) and 2 of ($x_10_*))) or
            ((1 of ($x_20_*) and 1 of ($x_15_*) and 1 of ($x_10_*) and 1 of ($x_5_*))) or
            ((1 of ($x_20_*) and 1 of ($x_15_*) and 2 of ($x_10_*))) or
            ((1 of ($x_20_*) and 2 of ($x_15_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_SL_2147962044_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SL!MTB"
        threat_id = "2147962044"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 ca c1 e9 06 6b c9 ?? 2b c1 48 98 42 0f b6 0c 28 41 30 49 ?? 45 3b c2 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SL_2147962044_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SL!MTB"
        threat_id = "2147962044"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 8d 51 01 44 0f b6 ca 0f b6 d2 0f b6 44 14 60 42 8d 0c 10 44 0f b6 d1 0f b6 c9 44 0f b6 5c 0c 60 44 88 5c 14 60 88 44 0c 60 02 44 14 60 0f b6 c0 0f b6 44 04 60 41 30 00 49 83 c0 01 49 39 d8 75 be}  //weight: 2, accuracy: High
        $x_2_2 = "prefs.tmp" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ABM_2147962147_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ABM!MTB"
        threat_id = "2147962147"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "aHR0cHM6Ly9oaXRwYWsub3JnL3BhZ2UucGhwP3R5bm9yPQ==" ascii //weight: 3
        $x_2_2 = "cG93ZXJzaGVsbC5leGUgLU5vUHJvZmlsZSAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtV2luZG93U3R5bGUgSGlkZGVuIC1Db21tYW5k" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GHT_2147962214_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GHT!MTB"
        threat_id = "2147962214"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {80 74 24 21 32 80 74 24 22 33 80 74 24 23 34 80 74 24 24 35 80 74 24 25 36 80 74 24 26 37 80 74 24 27 38 66 89 4c 24 28 80 f1 39 80 74 24 29 3a 34 3b c6 44 24 20 42 88 44 24 2a 48 8d 44 24 20 88 4c 24 28 0f 1f 44 00 00 49 ff c0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GHT_2147962214_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GHT!MTB"
        threat_id = "2147962214"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {c6 44 24 70 4e c6 44 24 71 74 c6 44 24 72 46 c6 44 24 73 72 c6 44 24 74 65 c6 44 24 75 65 c6 44 24 76 56 c6 44 24 77 69 c6 44 24 78 72 c6 44 24 79 74 c6 44 24 7a 75 c6 44 24 7b 61 c6 44 24 7c 6c c6 44 24 7d 4d c6 44 24 7e 65 c6 44 24 7f 6d c6 84 24 80 00 00 00 6f c6 84 24 81 00 00 00 72 c6 84 24 82 00 00 00 79 c6 84 24 83 00 00 00 00 48 8d 54 24 70 48 89 f1 ff 15}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LMA_2147962359_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LMA!MTB"
        threat_id = "2147962359"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {49 8b 0f 48 ff c6 49 8b 47 08 48 2b c1 48 c1 f8 03 48 0f af c2 48 3b f0}  //weight: 10, accuracy: High
        $x_1_2 = "Your computer is corrupted. Click OK to continue..." ascii //weight: 1
        $x_2_3 = "HAPPY NEW YEAR 2026... or is it" ascii //weight: 2
        $x_3_4 = "Virus detected. Formatting C:\\ in progress..." ascii //weight: 3
        $x_4_5 = "Your soul belongs to us now. OK" ascii //weight: 4
        $x_5_6 = "Your PC is dying. OK = accept fate" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATT_2147962371_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATT!MTB"
        threat_id = "2147962371"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {40 53 48 83 ec 20 48 8d 0d eb d6 16 00 ff 15 ?? ?? ?? ?? 48 8b c8 48 8d 15 53 a9 18 00 48 8b d8 ff 15 ?? ?? ?? ?? 48 8d 15 eb d6 16 00 48 8b cb}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ATT_2147962371_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ATT!MTB"
        threat_id = "2147962371"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {c6 45 f0 56 c6 45 f1 69 c6 45 f2 72 c6 45 f3 74 c6 45 f4 75 c6 45 f5 61 c6 45 f6 6c c6 45 f7 41 c6 45 f8 6c c6 45 f9 6c c6 45 fa 6f c6 45 fb 63}  //weight: 2, accuracy: High
        $x_1_2 = {c6 45 00 56 c6 45 01 69 c6 45 02 72 c6 45 03 74 c6 45 04 75 c6 45 05 61 c6 45 06 6c c6 45 07 50 c6 45 08 72 c6 45 09 6f c6 45 0a 74 c6 45 0b 65 c6 45 0c 63 c6 45 0d 74}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SJ_2147962377_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SJ!MTB"
        threat_id = "2147962377"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {89 44 24 54 41 8d 4e 01 41 b8 70 02 00 00 8b c2 c1 e8 1e 33 c2 69 d0 ?? ?? ?? ?? 03 d1 89 54 8c 54 48 ff c1 49 3b c8 72 e5}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHB_2147962381_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHB!MTB"
        threat_id = "2147962381"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = "WUDFCompanionHoste.exe" ascii //weight: 20
        $x_30_2 = "StartMenuExperienceHostker.exe" ascii //weight: 30
        $x_50_3 = {48 2b c8 0f b6 44 0c 70 41 30 40 ?? 49 83 c0 ?? 4b 8d 04 01 48 3d ?? ?? ?? ?? 0f}  //weight: 50, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXH_2147962383_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXH!MTB"
        threat_id = "2147962383"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {ff c7 48 83 c6 08 3b f9 7d 0a 48 8b 06 48 85 c0 48 0f 45 d8 ff c7 48 83 c6 08 3b f9 7c cc}  //weight: 20, accuracy: High
        $x_2_2 = "disable Execution Policy enforcement" ascii //weight: 2
        $x_2_3 = "disable AMSI" ascii //weight: 2
        $x_2_4 = "disable ETW Provider" ascii //weight: 2
        $x_1_5 = "POWERSHELL INFORMATION STREAM" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MCC_2147962459_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MCC!MTB"
        threat_id = "2147962459"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4c 8b c3 8b c1 ff c1 99 41 f7 f9 48 63 c2 8a 04 38 41 30 00 49 ff c0 3b ce 7c e8}  //weight: 5, accuracy: High
        $x_4_2 = {4c 2b c8 4c 8b c0 8b c2 ff c2 83 e0 03 42 8a 04 28 43 32 04 01 41 88 00 49 ff c0 81 fa f0 04 00 00 7c e3}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RR_2147962573_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RR!MTB"
        threat_id = "2147962573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {94 33 01 00 b5 33 01 00 d3 33 01 00 f1 33 01 00 0f 34 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RR_2147962573_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RR!MTB"
        threat_id = "2147962573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 80 30 84 41 80 70 01 85 41 80 70 02 86 41 80 70 03 87 41 80 70 04 88 41 80 70 05 89 41 80 70 06 8a 41 80 70 07 8b 41 80 70 08 8c 41 80 70 09 8d 41 80 70 0a 8e 41 88 78 0c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RR_2147962573_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RR!MTB"
        threat_id = "2147962573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 03 ce 48 89 8c 24 e0 00 00 00 48 33 94 24 08 01 00 00 48 89 94 24 d8 00 00 00 4c 8b ac 24 00 01 00 00 4d 03 dd 4c 89 9c 24 d0 00 00 00 48 8b bc 24 f8 00 00 00 48 33 f7 44 89 84 24 f4 00 00 00 45 8b f9 45 2b f8 41 83 ff 20 7e 06}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RR_2147962573_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RR!MTB"
        threat_id = "2147962573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "discord_game_sdk.dll" ascii //weight: 1
        $x_1_2 = "DiscordCreate" ascii //weight: 1
        $x_1_3 = "api-ms-win-crt-locale-l1-1-0.dll" ascii //weight: 1
        $x_1_4 = "6ooPbAPT" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RR_2147962573_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RR!MTB"
        threat_id = "2147962573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 03 ce 48 89 8c 24 e0 00 00 00 48 33 94 24 08 01 00 00 48 89 94 24 d8 00 00 00 4c 8b ac 24 00 01 00 00 4d 03 dd 4c 89 9c 24 d0 00 00 00 48 8b bc 24 f8 00 00 00 48 33 f7 44 89 84 24 f4 00 00 00 45 8b f9 45 2b f8 41 83 ff 20 7e 06}  //weight: 1, accuracy: High
        $x_1_2 = "0IC3b9xQlIYDEJU3" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RR_2147962573_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RR!MTB"
        threat_id = "2147962573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 33 c2 c1 ea 08 0f b6 c8 0f b6 46 05 41 33 94 [0-6] 48 33 c2 c1 ea 08 0f b6 c8 0f b6 46 06 41 33 94 [0-6] 48 33 c2 c1 ea 08 0f b6 c8 0f b6 46 07 48 83 c6 08 41 33 94 [0-6] 48 33 c2 c1 ea 08 0f b6 c8 41 33 94 [0-6] 8b ca 49 83 e8 01}  //weight: 1, accuracy: Low
        $x_1_2 = "bdata_pack\\jobfs_b.js" ascii //weight: 1
        $x_1_3 = "bdata_pack\\jobfs_n.js" ascii //weight: 1
        $x_1_4 = "bdata_pack\\jpack.js" ascii //weight: 1
        $x_1_5 = "bdata_pack\\ugate.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RR_2147962573_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RR!MTB"
        threat_id = "2147962573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 03 d1 48 8b ca 0f b6 09 33 c8 8b c1 48 8b 8c 24 [0-5] 48 8b 94 24 [0-5] 48 03 d1 48 8b ca 88 01}  //weight: 1, accuracy: Low
        $x_1_2 = "keyword-on.net" ascii //weight: 1
        $x_1_3 = "servehalflife.com" ascii //weight: 1
        $x_1_4 = "matsukawa.nagano.jp" ascii //weight: 1
        $x_1_5 = "higashihiroshima.hiroshima.jp" ascii //weight: 1
        $x_1_6 = "kochi.kochi.jp" ascii //weight: 1
        $x_1_7 = "kaneyama.fukushima.jp" ascii //weight: 1
        $x_1_8 = "rag-cloud.hosteur.com" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_RR_2147962573_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.RR!MTB"
        threat_id = "2147962573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {08 a8 a7 31 bf 13 0f 52 f2 ec 32 6c 81 0f}  //weight: 1, accuracy: High
        $x_1_2 = "msiexec.exe" wide //weight: 1
        $x_1_3 = "rpoedcamusv" wide //weight: 1
        $x_1_4 = "mewuifsoarpcvxgh!" wide //weight: 1
        $x_1_5 = "RUVEH?IJDqXFAtPYZlgmnc" wide //weight: 1
        $x_1_6 = "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\RunOnceEntries" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ABMT_2147962645_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ABMT!MTB"
        threat_id = "2147962645"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "cmd.exe /C powercfg /hibernate off" ascii //weight: 1
        $x_1_2 = "cmd.exe /C powercfg /change monitor-timeout-ac 0" ascii //weight: 1
        $x_1_3 = {3a 2f 2f 63 79 76 6f 72 61 2e 6e 65 74 [0-10] 2e 74 78 74}  //weight: 1, accuracy: Low
        $x_1_4 = {3a 2f 2f 65 63 68 6f 6c 69 6e 6b 72 2e 63 6f 6d [0-10] 2e 74 78 74}  //weight: 1, accuracy: Low
        $x_1_5 = "Loader.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LMU_2147962692_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LMU!MTB"
        threat_id = "2147962692"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 89 44 24 60 33 d2 48 8b 4c 24 60 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 33 d2 b9 b8 ?? ?? ?? f7 f1 8b c2 05 e8 03 00 00 8b c8 ?? ?? ?? ?? ?? ?? c7 44 24 20 00 00 00 00 45 33 c9 45 33 c0 33 d2 48 8d 0d a3 8e 01}  //weight: 20, accuracy: Low
        $x_15_2 = "shellcode.dat" ascii //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PAA_2147962746_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PAA!MTB"
        threat_id = "2147962746"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {3d 54 5f 25 25 22 0d 0a 25 65 5a 74 4e 79 48 47 73 52 49 7a 45 50 76 6b 25 25 65 4f 70 53 4e 59 69 6e 4e 69 6f 4c 53 73 7a 25}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHN_2147962858_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHN"
        threat_id = "2147962858"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {52 00 53 00 49 00 4f 00 4e 00 5f 00 49 00 4e 00 46 00 4f 00 00 00 00 00 bd 04 ef fe 00 00 01 00}  //weight: 10, accuracy: High
        $x_20_2 = "payload_temp.dll" ascii //weight: 20
        $x_30_3 = "_payload_init" ascii //weight: 30
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ALAB_2147963136_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ALAB!MTB"
        threat_id = "2147963136"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Clipboard replacer: started" ascii //weight: 1
        $x_1_2 = "AMSI: bypassed" ascii //weight: 1
        $x_1_3 = "CoreMain: sandbox check passed" ascii //weight: 1
        $x_1_4 = "ntdll unhooked (clean copy)" ascii //weight: 1
        $x_1_5 = "evasion init done" ascii //weight: 1
        $x_1_6 = "Collecting Telegram data (main thread)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ISL_2147963432_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ISL!MTB"
        threat_id = "2147963432"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 8b c1 49 f7 f2 42 0f b6 04 1a 41 30 04 09 48 ff c1 49 3b c8 72 e7}  //weight: 5, accuracy: High
        $x_4_2 = {0f b6 04 0a 41 32 04 08 88 01 48 8d 49 01 48 83 ee 01 75 ec}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PGTE_2147963457_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PGTE!MTB"
        threat_id = "2147963457"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {68 74 74 70 3a 2f 2f 38 33 2e 32 31 37 2e 32 30 39 2e 31 36 39 3a 35 35 35 33 2f 66 69 6c 65 73 2f [0-15] 2e [0-10] 76 65 63 74 6f 72 20 74 6f 6f 20 6c 6f 6e 67}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LMV_2147964016_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LMV!MTB"
        threat_id = "2147964016"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ReflectiveLoader@@YA_KPEAX@Z" ascii //weight: 1
        $x_2_2 = "[ENV] Search string length: %zu characters" ascii //weight: 2
        $x_3_3 = "CRITICAL EXCEPTION: Hook installation failed" ascii //weight: 3
        $x_4_4 = "HVNCInjection.x64" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PAB_2147964021_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PAB!MTB"
        threat_id = "2147964021"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {75 53 48 8d 15 e6 2f 00 00 48 8d 8c 24 80 02 00 00 ff 15 78 2c 00 00 48 85 c0 75 39 48 8d 15 dc 2f 00 00 48 8d 8c 24 80 02 00 00 ff 15 5e 2c 00 00 48 85 c0 75 1f 48 8d 15 d2 2f 00 00 48 8d 8c 24 80 02 00 00 ff 15 44 2c 00 00 48 f7 d8}  //weight: 3, accuracy: High
        $x_1_2 = "[ERR] Inject failed (%d). Run as Admin." ascii //weight: 1
        $x_1_3 = "InternetOpenUrlA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CQ_2147964031_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CQ!MTB"
        threat_id = "2147964031"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 c7 44 24 ?? ?? ?? ?? ?? 48 8d 15 ?? ?? ?? ?? 4c 8d 0d ?? ?? ?? ?? 48 8d 74 24 ?? 41 b8 ?? ?? ?? ?? 48 89 f1 ff d0}  //weight: 5, accuracy: Low
        $x_5_2 = {48 89 f8 48 03 05 ?? ?? ?? ?? 48 83 c4 ?? 5f 5e 48 ff e0}  //weight: 5, accuracy: Low
        $x_1_3 = "[+] hello wold!" ascii //weight: 1
        $x_1_4 = "crypt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXI_2147964063_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXI!MTB"
        threat_id = "2147964063"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b 04 24 48 ff c0 48 89 04 24 48 83 3c 24 42 73 ?? 48 8b 04 24 48 8b 0d ?? ?? ?? ?? 48 03 c8 48 8b c1 0f be 00 83 f0 34 48 8b 0c 24 48 8b 54 24 ?? 48 03 d1 48 8b ca 88 01 eb}  //weight: 30, accuracy: Low
        $x_10_2 = {48 33 c4 48 89 84 24 ?? ?? ?? ?? 48 8d 84 24 ?? ?? ?? ?? 48 8b f8 33 c0 b9 43 00 00 00 f3 aa 48 8d 8c 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CR_2147964554_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CR!MTB"
        threat_id = "2147964554"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "RPOC" ascii //weight: 2
        $x_1_2 = ".encrypted" ascii //weight: 1
        $x_1_3 = "XMR Wallet" ascii //weight: 1
        $x_1_4 = "DiscordBot" ascii //weight: 1
        $x_1_5 = "SYSTEM LOCKED" ascii //weight: 1
        $x_1_6 = "DisableTaskMgr" ascii //weight: 1
        $x_1_7 = "svchost_cleanup.bat" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CR_2147964554_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CR!MTB"
        threat_id = "2147964554"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 0f b6 04 12 83 f0 ?? 0f b6 c0 66 89 04 51 48 83 c2 01 49 39 d1 75}  //weight: 5, accuracy: Low
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion" ascii //weight: 1
        $x_1_3 = "\\AppData\\Local" ascii //weight: 1
        $x_1_4 = "\\AppData\\Roaming" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AVD_2147964606_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AVD!MTB"
        threat_id = "2147964606"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 94 03 ?? ?? ?? ?? 0f b6 c2 32 c1 42 88 44 0c ?? 3a d1}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AVD_2147964606_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AVD!MTB"
        threat_id = "2147964606"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8a 14 01 83 f2 ?? 41 88 14 04 48 ff c0 48 83 f8 ?? 75}  //weight: 2, accuracy: Low
        $x_2_2 = {8a 14 01 83 f2 ?? 88 14 06 48 ff c0 48 83 f8 ?? 75}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 30 72 00 49 ff c2 49 ff cd 75 ?? da 32 32 32}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 8a c9 41 0f be c1 80 e1 03 4f 8d 04 11 c0 e1 03 ba 25 93 39 30 d3 ea 49 ff c1 41 32 14 30 6b c8 13 32 d1 41 88 10 49 83 f9 0c}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b c7 66 33 84 4b f0 17 0a 00 66 89 44 4c 20 49 03 cc 48 83 f9 0c 72 ?? 48 8d 55 80 48 8d 4c 24 20}  //weight: 20, accuracy: Low
        $x_10_2 = {48 63 c2 ff c2 45 6b c0 21 0f b6 4c 05 d7 48 63 c2 44 03 c1 80 7c 05 d7 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 81 33 be ba fe ca 49 83 c3 04 48 83 e8 01 75 ?? 8b 06 48 8d 56 08 b9 04 01 00 00 41 89 45 00 8b 46 04 48 2b d3}  //weight: 20, accuracy: Low
        $x_10_2 = {41 8b 08 8b c1 41 33 c1 44 8b c9 41 89 00 49 83 c0 04 48 83 ea 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {4d 8b 04 c8 4d 8b 88 90 00 00 00 8a 44 24 57 41 30 c1 4c 89 d8 41 c0 c9 02 41 80 c1 53 41 80 c1 9d 41 0f b6 c9 4c 8d 04 0c 49 81 c0 90 00 00 00 4c 89 84 24 88 00 00 00 4d 8d b3 18 01 00 00 49 8b 4b 20}  //weight: 20, accuracy: High
        $x_10_2 = {41 c6 45 00 07 48 8b 10 4c 8b 40 10 b9 c6 85 50 41 81 c1 ca 3a 4a f1 c1 c9 0a f7 d1 81 f1 46 59 f3 db 41 89 c9 4d 39 cc}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "W--watchdog %u" ascii //weight: 1
        $x_2_2 = "%s%s.bak" ascii //weight: 2
        $x_3_3 = "ProgramData" ascii //weight: 3
        $x_4_4 = "%s\\AhaLog\\%s.bak" ascii //weight: 4
        $x_5_5 = "--shellcode" ascii //weight: 5
        $x_6_6 = "--payload" ascii //weight: 6
        $x_7_7 = "%s\\applog.db" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 8b 4b 1c 49 03 c9 44 8b 14 91 4d 03 d1 4d 3b d3 76 ?? 49 8d 04 2b 4c 3b d0 73 ?? 41 be c5 9d 1c 81 49 8b ff 44 89 74 24 70 44 89 74 24 74 4c 8b 54 24 70 49 c1 ea 20}  //weight: 20, accuracy: Low
        $x_10_2 = {0f 10 47 58 66 0f 7e c0 66 83 e8 08 45 85 f6 74 ?? 66 0f 73 d8 08 ba c5 9d 1c 81 66 48 0f 7e c1 0f b7 c0 48 d1 e8 4c 8d 04 41 49 3b c8}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 b9 ca b2 d4 80 2f 67 24 6b 4c 89 8c 24 c8 08 00 00 c7 84 24 fc 04 00 00 1c dd 7b 9d 49 b9 54 f2 4b a2 2d c7 c7 e4 4c 89 8c 24 d0 08 00 00 66 c7 84 24 16 01 00 00 74 48 4c 8d 8c 24 90 03 00 00 41 c6 01 ac 4c 8d 1d a7 81 03 00 4c 89 9c 24 00 05 00 00 48 c7 84 24 08 05 00 00 5d 00 00 00 4c 89 8c 24 10 05 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {0f b7 74 24 2e 44 29 f6 66 c1 ce 04 01 ee 40 88 74 24 30}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_1_1 = ", encPayload.size=" ascii //weight: 1
        $x_2_2 = "\\browser_decryption.log" ascii //weight: 2
        $x_3_3 = "wallet.json.encrypted" ascii //weight: 3
        $x_4_4 = "Payload DLL: DecryptData SUCCESS, key_len=%d bytes" ascii //weight: 4
        $x_5_5 = "Payload DLL: Completed successfully" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "while(c--)if(k[c])p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c])" ascii //weight: 1
        $x_2_2 = "return p}('m(d(p,a,c,k,e,r){e=d(c){f c.n(a)}" ascii //weight: 2
        $x_3_3 = "<p>The requested URL {} was not found on this server.</p>" ascii //weight: 3
        $x_4_4 = "'':e(parseInt(c/a)))+((c=c%a)>35" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LR_2147964862_10
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LR!MTB"
        threat_id = "2147964862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "shared_log.txt" ascii //weight: 1
        $x_2_2 = "FindResourceW failed:" ascii //weight: 2
        $x_3_3 = "LoadResource failed:" ascii //weight: 3
        $x_4_4 = "LockResource failed:" ascii //weight: 4
        $x_5_5 = "Resource loaded:" ascii //weight: 5
        $x_6_6 = "payloadData mem alloc failed:" ascii //weight: 6
        $x_7_7 = "9bc3728e826ac940a9ef2c6a4d960ff095a07c21cde6be9578b4a59cd2e41ef4f2cf517075e582c184c7c08f570ababd" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LRA_2147964866_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LRA!MTB"
        threat_id = "2147964866"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f b6 84 0c e8 00 00 00 34 7a 88 84 0c d0 01 00 00 48 8d 49 01 49 83 e8 01 75 ?? 40 88 b4 24 d9 01 00 00 33 d2 41 b8 00 04 00 00 48 8d 8c 24 40 02 00 00}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXK_2147964949_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXK!MTB"
        threat_id = "2147964949"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4c 39 ca 74 19 41 89 c2 41 80 e2 38 c4 42 ab f7 d0 46 30 14 09 49 ff c1 48 83 c0 08 eb e2}  //weight: 30, accuracy: High
        $x_10_2 = {48 89 84 24 b8 00 00 00 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 84 24 07 01 00 00 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 84 24 00 01 00 00 41 80}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXK_2147964949_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXK!MTB"
        threat_id = "2147964949"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {aa bb cc dd c7 45 ?? ee ff 11 22 c7 45 ?? 33 44 55 66 48 c7 45 ?? 29 00 00 00 c6 45}  //weight: 20, accuracy: Low
        $x_10_2 = {48 ba 87 7d 33 57 6b 7a 5b a9 48 89 85 ?? ?? ?? ?? 48 8b cb 48 8b f0 e8 ?? ?? ?? ?? 48 ba 65 9e 4d 35 47 f8 20 65}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKI_2147964952_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKI!MTB"
        threat_id = "2147964952"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 84 24 30 02 00 00 48 05 90 13 00 00 48 89 44 24 48 48 8b 44 24 48 48 89 44 24 50 48 8b 44 24 50 48 89 44 24 30 48 8b 44 24 30 48 c7 00 00 00 00 00 48 8b 44 24 30 48 c7 40 08 00 00 00 00 48 8b 44 24 30 48 c7 40 10}  //weight: 20, accuracy: High
        $x_15_2 = "nvmlSystemGetDriverVersion" ascii //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AA_2147965021_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AA!MTB"
        threat_id = "2147965021"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_16_1 = {48 33 c1 49 33 c0 48 8b c8 48 c1 e9 ?? 48 33 c8 49 0f af c9 48 8b c1 48 c1 e8 ?? 48 33 c1 49 0f af c2 48 8b c8 48 c1 e9 ?? 48 33 c8 48 8d 44 24 20 48 3b d0 75}  //weight: 16, accuracy: Low
        $x_4_2 = {0f b6 02 48 ff c2 0f b6 cb 48 33 c8 c1 eb ?? 48 8d 44 24 4c 41 33 1c 88 48 3b d0 72}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AA_2147965021_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AA!MTB"
        threat_id = "2147965021"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "\\\\.\\pipe\\PayloadPipe_%lu" ascii //weight: 30
        $x_20_2 = "config_get_browser_config" ascii //weight: 20
        $x_10_3 = "{\"domain\":\"%s\",\"name\":\"%s\",\"value\":\"%s\",\"path\":\"%s\",\"expires\":%lld,\"secure\":%s,\"httpOnly\":%s,\"sameSite\":\"%s\"}" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AA_2147965021_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AA!MTB"
        threat_id = "2147965021"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "DEBUG: What do you think you're doing user" ascii //weight: 10
        $x_20_2 = "shutdown /s /t 60 /c \"Windows will shutdown in a minute" ascii //weight: 20
        $x_30_3 = "cmd /c start /min powershell -Command Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = '" ascii //weight: 30
        $x_40_4 = "Windows Executable Helper Module Task" ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LRB_2147965175_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LRB!MTB"
        threat_id = "2147965175"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {4d 89 d1 49 83 c9 02 46 0f be 0c 09 41 c1 e1 10 49 83 ca 01 46 0f be 14 11 41 c1 e2 08 45 31 d1}  //weight: 20, accuracy: High
        $x_10_2 = {46 0f be 14 89 46 0f be 5c 89 01 41 c1 e3 08 45 09 d3 46 0f be 54 89 02 41 c1 e2 10 42 0f b6 74 89 03 c1 e6 18 44 09 d6 44 09 de}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LRC_2147965376_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LRC!MTB"
        threat_id = "2147965376"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+]Executing shellcode...." ascii //weight: 1
        $x_2_2 = "Release\\MYFIRSTMALWARE" ascii //weight: 2
        $x_3_3 = "[*] All chunks written." ascii //weight: 3
        $x_4_4 = "[*] Wrote" ascii //weight: 4
        $x_5_5 = "[*] Allocated memory at:" ascii //weight: 5
        $x_6_6 = "secret" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKC_2147965480_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKC!MTB"
        threat_id = "2147965480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 4c 24 2c 48 63 c9 8b 54 24 2c 69 d2 ?? ?? ?? ?? 81 c2 ?? ?? ?? ?? 66 33 54 4c 30 8b 4c 24 2c 48 63 c9 66 89 54 4c 30 ff 44 24 2c 8b 4c 24 2c 83 f9 0c}  //weight: 20, accuracy: Low
        $x_10_2 = "REMUS LOG" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKC_2147965480_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKC!MTB"
        threat_id = "2147965480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "mason_shH" ascii //weight: 5
        $x_4_2 = "mason_passwords" ascii //weight: 4
        $x_3_3 = "mason_keylog_start" ascii //weight: 3
        $x_2_4 = "mason_discord_tokens" ascii //weight: 2
        $x_1_5 = "mason_uac_bypass_cmstp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKD_2147965482_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKD!MTB"
        threat_id = "2147965482"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Global\\AntigravityRAT_SingleInstance_Mutex" ascii //weight: 5
        $x_4_2 = "taskkill /F /IM chrome.exe /T > NUL 2>&1" ascii //weight: 4
        $x_3_3 = "taskkill /F /IM msedge.exe /T > NUL 2>&1" ascii //weight: 3
        $x_2_4 = "\\Mozilla\\Firefox\\Profiles\\*" ascii //weight: 2
        $x_1_5 = "[*] Stealing: " ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHF_2147965512_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHF!MTB"
        threat_id = "2147965512"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b c1 83 e0 ?? 0f b6 44 10 ?? 32 04 0e 88 04 0f 48 ff c1 48 3b cb 72}  //weight: 30, accuracy: Low
        $x_20_2 = {66 0f 67 c9 66 0f 67 c9 66 0f 6e c0 0f 57 c8 66 0f 7e c8 66 89 04 0f}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHF_2147965512_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHF!MTB"
        threat_id = "2147965512"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {89 c2 48 69 c9 ?? ?? ?? ?? 48 c1 e9 ?? 29 ca d1 ea 01 ca c1 ea ?? 69 d2 ?? ?? 00 00 29 d0 69 ?? ?? 0b 00 00 48 89 d0}  //weight: 30, accuracy: Low
        $x_20_2 = "\\\\.\\pipe\\dumper_pipe_" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_WD_2147965665_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.WD!MTB"
        threat_id = "2147965665"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {b8 d3 4d 62 10 41 f7 e0 c1 ea 03 0f be c2 6b c8 7d 41 0f b6 c0 2a c1 2c 71 41 30 01 41 ff c0 4d 8d 49 01 41 83 f8 10 7c d7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHA_2147965874_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHA!MTB"
        threat_id = "2147965874"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {45 f0 80 f1 ?? 48 83 7d 08 0f 48 0f 47 45 f0 42 88 0c 08 49 ff c1 48 8b 4d 00 4c 3b c9 72}  //weight: 30, accuracy: Low
        $x_20_2 = "Global\\WidgetsPlatformMutex" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_KKF_2147965902_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KKF!MTB"
        threat_id = "2147965902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {89 c2 c1 e2 05 01 d0 41 0f b6 14 0a 31 d0 88 04 0b 48 83 c1 01 48 83 f9 20}  //weight: 20, accuracy: High
        $x_10_2 = {45 0f b6 04 01 45 30 04 06 48 83 c0 01 48 39 d0 75 ee}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CZ_2147965920_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CZ!MTB"
        threat_id = "2147965920"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 31 e5 48 83 c3 01 40 88 2c 30 48 8b 84 24}  //weight: 5, accuracy: High
        $x_5_2 = {48 89 c8 0f b6 09 4c 8d 40 ?? 48 83 c0 01 29 c1 8d 14 01 30 10 48 83 c0 01 4c 39 c0 75}  //weight: 5, accuracy: Low
        $x_1_3 = "--no-antivm" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CS_2147966000_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CS!MTB"
        threat_id = "2147966000"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {47 88 14 18 4d 8d 4b ?? 49 39 c9 7d 2f 4d 89 ca 49 83 e1 ?? 4d 89 d3 4d 29 ca 46 0f b6 0c 1a 49 83 fa}  //weight: 5, accuracy: Low
        $x_5_2 = {46 0f b6 54 14 ?? 45 31 ca 49 39 cb 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHO_2147966055_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHO!MTB"
        threat_id = "2147966055"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "180"
        strings_accuracy = "High"
    strings:
        $x_60_1 = "DecryptGcmV10 failed: blobLen=%d, payloadLen=%d, ctLen=%d, status=0x%08X" ascii //weight: 60
        $x_50_2 = "%s\\%s\\Local State" ascii //weight: 50
        $x_40_3 = "\\output\\gcm_v10_debug.txt" ascii //weight: 40
        $x_15_4 = "BraveSoftware\\Brave-Browser\\User Data" ascii //weight: 15
        $x_10_5 = "Google\\Chrome\\User Data" ascii //weight: 10
        $x_5_6 = "Microsoft\\Edge\\User Data" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXL_2147966102_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXL!MTB"
        threat_id = "2147966102"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[+] Exfiltration complete." ascii //weight: 30
        $x_20_2 = "[*] Harvesting browser data..." ascii //weight: 20
        $x_5_3 = "WiFiPasswords.txt" ascii //weight: 5
        $x_5_4 = "CreditCards.txt" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXL_2147966102_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXL!MTB"
        threat_id = "2147966102"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "\\shellcode\\ams2" ascii //weight: 20
        $x_15_2 = "Vm0wd2QyVkZNVWRXV0doVFYwZG9WMWx0ZEhkVE1WcHpXa2M1V0ZKdGVIbFdNalZyVmxVeFYyTkVRbUZXVjFKSVdWWlZlRll4VG5OWGJGcHBWa1ZhU1ZadE1UUlRNazE0V2toT2" ascii //weight: 15
        $x_10_3 = "Vm0wd2VFMUdSWGROVldSWFYwZG9WbGxVUW1GV1ZsbDNXa1JTVjAxWGVEQlpNM0JIWVd4S2MxZHFRbFZXYlUweFZteFZlRll5U2tsYVJtUnBWMFpLYjFac1ZtRldNVnBXVFZWV2FHVnFRVGs9" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXM_2147966104_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXM!MTB"
        threat_id = "2147966104"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "65"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[HOOK] Raw Intercepted Data:" ascii //weight: 30
        $x_20_2 = "[HOOK] Intercepted plaintext:" ascii //weight: 20
        $x_10_3 = "[PATCH] Persistent scan replaced at:" ascii //weight: 10
        $x_5_4 = "HookDLL" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPKC_2147966143_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPKC!MTB"
        threat_id = "2147966143"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Minecraft Java Edition Client Injector" ascii //weight: 10
        $x_5_2 = "Place Injector.exe next to Client" ascii //weight: 5
        $x_2_3 = "WriteProcessMemory failed" ascii //weight: 2
        $x_1_4 = "Client injected successfully" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKJ_2147966288_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKJ!MTB"
        threat_id = "2147966288"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {46 0f b7 14 49 45 8d 5a bf 41 8d 5a 20 66 41 83 fb 1a 41 0f 43 da 44 0f b6 d3 49 31 c2 4d 0f af d0 0f b6 c7 4c 31 d0 49 0f af c0 49 ff c1 4c 39 ca}  //weight: 20, accuracy: High
        $x_15_2 = {44 0f b6 c1 49 31 d0 4d 0f af c1 8a 08 48 ff c0 4c 89 c2 84 c9}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LRE_2147966303_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LRE!MTB"
        threat_id = "2147966303"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b6 c8 49 8b d1 80 e1 07 c0 e1 03 48 d3 ea 41 30 14 00 48 ff c0 48 83 f8 02}  //weight: 20, accuracy: High
        $x_10_2 = {80 79 07 00 74 ?? 80 31 99 80 71 01 ad 80 71 02 29 80 71 03 5d 80 71 04 15 80 71 05 03 80 71 06 65 c6 41 07 00}  //weight: 10, accuracy: Low
        $x_5_3 = {80 79 05 00 74 ?? 80 31 3d 80 71 01 fb 80 71 02 4d 80 71 03 09 80 71 04 af c6 41 05 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_KGX_2147966334_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.KGX!MTB"
        threat_id = "2147966334"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "heiDll3.dll" ascii //weight: 2
        $x_2_2 = "WavesUpdate" ascii //weight: 2
        $x_2_3 = "vmtoolsd.exe" ascii //weight: 2
        $x_2_4 = "%s\\Microsoft\\MMC\\chgport.exe" ascii //weight: 2
        $x_2_5 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SM_2147966785_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SM!MTB"
        threat_id = "2147966785"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 d7 f7 ea c1 fa 05 89 f8 c1 ff 1f 29 fa 6b d2 61 89 c7 29 d0 31 e8 89 da c1 e3 05 29 d3 31 c3 88 1c 11}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_DC_2147966832_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.DC!MTB"
        threat_id = "2147966832"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 8d 4d ff 8b cf 42 8b 14 8b 44 8d 04 bd 00 00 00 00 8b c2 c1 e9 03 c1 e8 05 44 33 c0 8b c2 c1 e0 04 33 c8 8b c5 83 e0 03 44 03 c1 49 33 c3 41 8b e9 41 33 14 84 41 8b c2 33 c7 03 d0 44 33 c2 45 29 07 41 8b 3f 4d 8d 7f fc 45 85 c9 75}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ABTS_2147966965_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ABTS!MTB"
        threat_id = "2147966965"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {48 89 c2 83 e2 1f 41 0f b6 14 14 30 14 01 48 83 c0 01 49 39 c2 75 e9}  //weight: 3, accuracy: High
        $x_2_2 = "decrypt: kl=%d data_sz=%lu" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXJ_2147967065_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXJ!MTB"
        threat_id = "2147967065"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 41 83 f8 19 0f 47 d1 0f b6 c2 41 33 c2 69 c8 93 01 00 01 41 0f b7 01 44 8b d1 41 c1 ea 10 44 33 d1 66 85 c0}  //weight: 30, accuracy: High
        $x_20_2 = {eb cc 48 89 6c 24 58 e8 ?? ?? ?? ?? b9 90 d4 15 9d 48 8b d8 e8 ?? ?? ?? ?? 4c 8b f0 48 85 db}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ZGE_2147967356_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ZGE!MTB"
        threat_id = "2147967356"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f 57 c0 f2 0f 5a c2 f3 0f 11 44 24 ?? 66 4c 0f 7e c2 48 83 c4 58}  //weight: 5, accuracy: Low
        $x_5_2 = {f3 0f 10 e3 0f c6 e4 39 66 0f 6f d0 66 0f 6c d1 48 89 c9 66 0f 6d cf 30 44 37 ff 0f 57 e4 f2 0f 5a e0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHP_2147967422_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHP!MTB"
        threat_id = "2147967422"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "Low"
    strings:
        $x_40_1 = {48 89 c8 31 d2 49 f7 f0 48 8d 05 ?? ?? ?? ?? 0f b7 04 50 [0-5] 30 04 ?? 48 83 c1 ?? 49 39 cd 75}  //weight: 40, accuracy: Low
        $x_2_2 = "update.dat" ascii //weight: 2
        $x_3_3 = "-Command \"try{Add-MpPreference -ExclusionPath '%s' -Force" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHQ_2147967423_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHQ!MTB"
        threat_id = "2147967423"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {c4 c1 f9 6e c6 c4 c1 f9 6e cd c5 f1 6c c0 c4 e1 f9 6e c8 c5 fa 7e 54 24 70 c5 f1 6c ca c4 e3 7d 38 c1 ?? c4 e1 f9 6e ce c5 fa 7e 54 24 78 c5 e9 6c c9 c5 fa 7e 54 24 60}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SO_2147967722_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SO!MTB"
        threat_id = "2147967722"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {ff 15 a7 f1 00 00 48 8b d8 48 85 c0 74 56 48 89 74 24 28 48 8d 15 db f2 00 00 45 33 c9 c7 44 24 20 00 00 00 80 45 33 c0 48 8b c8 ff 15 6c f1 00 00 48 8b f8 48 85 c0 74 22 4c 8d 4c 24 40 41 b8 00 10 00 00 48 8d 54 24 60 48 8b c8 ff 15 43 f1 00 00 48 8b cf ff 15 4a f1 00 00 48 8b cb ff 15 41 f1 00 00 b9 10 27 00 00 ff 15 ce ee 00 00 e9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHT_2147968061_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHT!MTB"
        threat_id = "2147968061"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {43 0f b6 14 08 8b c1 48 33 d0 0f b6 c2 c1 e9 ?? 33 0c 86 49 ff c0 4d 3b c2}  //weight: 3, accuracy: Low
        $x_1_2 = "shutdown /s /f /t 0" ascii //weight: 1
        $x_1_3 = "118.107.29.135" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHT_2147968061_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHT!MTB"
        threat_id = "2147968061"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "c56cadc1-681f-6d73-e396-d632d071d666" ascii //weight: 30
        $x_20_2 = "85c20251-6bd8-da4b-da7c-4263ea6c1d9b" ascii //weight: 20
        $x_10_3 = "5535f8fc-17a5-5288-d93f-77dfe457554d" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAE_2147968386_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAE!MTB"
        threat_id = "2147968386"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.main" ascii //weight: 1
        $x_1_2 = "main.isvutvjr" ascii //weight: 1
        $x_1_3 = "main.bczdupzeveib" ascii //weight: 1
        $x_1_4 = "main.uywzuvxrdyvouxx" ascii //weight: 1
        $x_1_5 = "main.ndmndrlb" ascii //weight: 1
        $x_1_6 = "main.wrgkzfzxvpzioo" ascii //weight: 1
        $x_1_7 = "main.boooiygw" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAE_2147968386_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAE!MTB"
        threat_id = "2147968386"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Shellcode thread created in callback" ascii //weight: 1
        $x_1_2 = "Shellcode copied to executable memory" ascii //weight: 1
        $x_1_3 = "Attempting self-injection" ascii //weight: 1
        $x_1_4 = "VirtualAllocEx succeeded" ascii //weight: 1
        $x_1_5 = "Self-injection thread is running" ascii //weight: 1
        $x_1_6 = "Self-injection completed - keeping thread alive" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LRK_2147968426_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LRK!MTB"
        threat_id = "2147968426"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 fe c1 45 0f b6 c1 42 8a 54 04 30 44 02 d2 41 0f b6 ca 8a 44 0c 30 42 88 44 04 30 88 54 0c 30 42 02 54 04 30 0f b6 c2 8a 0b 2a 4c 04 30 41 88 0b 48 ff c3 49 ff c3 48 83 ef 01}  //weight: 20, accuracy: High
        $x_2_2 = "Calling entrypoint of test dll" ascii //weight: 2
        $x_3_3 = "decrypted test dll" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_VGK_2147968691_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.VGK!MTB"
        threat_id = "2147968691"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b c2 48 8d 4d e4 48 03 c8 ff c2 0f b6 01 41 2a c1 41 32 c0 88 01 8b 45 e0 3b d0 73 0c 44 0f b6 4d fd 44 0f b6 45 fc eb d7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_VGL_2147968692_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.VGL!MTB"
        threat_id = "2147968692"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b c2 48 8d 4c 24 24 48 03 c8 ff c2 0f b6 01 41 2a c1 41 32 c0 88 01 8b 44 24 20 3b d0 73 0e 44 0f b6 4c 24 31 44 0f b6 44 24 30 eb d3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAD_2147968737_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAD!MTB"
        threat_id = "2147968737"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {30 08 48 8d 0c 02 83 e1 ?? 42 0f b6 0c 11 30 48 ?? 48 83 c0 04 49 8d 0c 00}  //weight: 1, accuracy: Low
        $x_1_2 = {0f b6 04 38 30 41 ?? 49 8d 04 0b 83 e0 ?? 0f b6 04 38 30 41}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Tedy_AHH_2147968833_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHH!MTB"
        threat_id = "2147968833"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {42 0f b6 0c 18 41 0f b6 40 ?? 0b d1 c1 e2 ?? 42 0f b6 0c 18 0b d1 3b df 73}  //weight: 30, accuracy: Low
        $x_20_2 = {8b d0 4d 8d 40 ?? c1 ea ?? 33 d0 0f b6 c1 41 0f b6 08 6b c0 ?? 03 c2 84 c9 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAE_2147968887_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAE!MTB"
        threat_id = "2147968887"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 89 c0 31 d2 49 f7 f2 89 c8 83 e0 1f 44 30 cb 40 30 eb 44 30 f7 40 30 df}  //weight: 1, accuracy: High
        $x_1_2 = {41 0f b6 1c 10 48 d3 e3 48 09 de 48 ff c2 48 83 c1 ?? 48 39 d7 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKL_2147969076_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKL!MTB"
        threat_id = "2147969076"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "inject_dll_nt" ascii //weight: 20
        $x_15_2 = "abe_helper.dll" ascii //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAF_2147969218_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAF!MTB"
        threat_id = "2147969218"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8d 94 24 ?? ?? ?? ?? 80 30 ?? 48 89 84 24 ?? ?? ?? ?? 48 8d 84 24 ?? ?? ?? ?? 0f 1f 44 00 00 80 30 ?? 80 70 01 ?? 48 83 c0 02 48 39 d0 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAG_2147969219_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAG!MTB"
        threat_id = "2147969219"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 c2 83 e2 ?? 41 0f b6 14 16 41 32 54 06 ?? 88 14 06 48 83 c0 01 48 39 c3 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LRL_2147969317_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LRL!MTB"
        threat_id = "2147969317"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 0f b6 0c 31 41 8b c1 99 41 f7 ff 48 63 c2 42 2a 0c 28 b8 81 80 80 80 41 f7 e1 c1 ea 07 2a ca 41 2a c9 c0 c9 03 41 88 0c 31 41 ff c1 44 3b cf}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 44 0d 00 34 aa 88 84 0d e8 00 00 00 48 ff c1 48 83 f9 1d}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CPIM_2147969399_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CPIM!MTB"
        threat_id = "2147969399"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 bb 21 2c 41 64 31 a1 49 e8 4c 8b d3 45 8b df 49 bc 5d ee a6 04 36 e6 7e f0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAH_2147969419_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAH!MTB"
        threat_id = "2147969419"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {31 c0 f3 48 ab 48 8d bc 24 ?? ?? ?? ?? 90 48 89 6c 24 ?? 48 8d 6c 24 ?? e8 ?? ?? ?? ?? 48 8b 6d 00 48 c7 84 24 ?? ?? ?? ?? 0a 00 00 00 48 8d 15 ?? ?? ?? ?? 48 89 94 24 ?? ?? ?? ?? 48 c7 84 24 ?? ?? ?? ?? 0a}  //weight: 10, accuracy: Low
        $x_1_2 = "Go build ID:" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PGTB_2147969422_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PGTB!MTB"
        threat_id = "2147969422"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {40 0f b6 c6 0f b6 84 04 ?? ?? ?? ?? 41 30 04 37 48 83 c6 01 4c 39 e6 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHR_2147969437_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHR!MTB"
        threat_id = "2147969437"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {c7 44 24 68 65 00 55 00 c7 44 24 6c 70 00 64 00 c7 44 24 70 61 00 74 00 c7 44 24 74 65 00 00 00}  //weight: 20, accuracy: High
        $x_30_2 = {48 8b c2 48 8d 49 ?? 83 e0 ?? 48 ff c2 0f b6 44 04 40 30 41 ff 48 83 ef ?? 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PAD_2147969637_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PAD!MTB"
        threat_id = "2147969637"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {31 c0 0f 1f [0-5] 00 00 0f b6 d0 0f b6 94 14 00 01 00 00 30 14 ?? 48 83 c0 01 48 39 f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHS_2147969664_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHS!MTB"
        threat_id = "2147969664"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {c6 44 24 70 ?? 0f b6 44 24 70 48 89 c1 48 83 f1 ?? 48 83 f0 ?? 65 48 8b 11 48 8b 1c 02 48 85 db 0f}  //weight: 30, accuracy: Low
        $x_20_2 = "LOADUST_BLOAT_ARMmini_loader_core.rs" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GCV_2147969811_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GCV!MTB"
        threat_id = "2147969811"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "_signer.bat" ascii //weight: 1
        $x_1_2 = "\\temp_cert.cer" ascii //weight: 1
        $x_1_3 = "SetWindowsHookExW" ascii //weight: 1
        $x_1_4 = "hook - cheatglobal.com" ascii //weight: 1
        $x_1_5 = "VALORANT-Win64-Shipping.exe" ascii //weight: 1
        $x_1_6 = "Set-AuthenticodeSignature -FilePath" ascii //weight: 1
        $x_1_7 = "powershell -ExecutionPolicy Bypass -Command" ascii //weight: 1
        $x_1_8 = "New-SelfSignedCertificate -Type CodeSigningCert -Subject" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPYA_2147969836_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPYA!MTB"
        threat_id = "2147969836"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {30 14 07 48 83 c0 01 48 39 e8 72 e9}  //weight: 4, accuracy: High
        $x_4_2 = {30 14 07 48 83 c0 01 4c 39 f0 72 e8}  //weight: 4, accuracy: High
        $x_1_3 = "ChainingModeGCM" ascii //weight: 1
        $x_1_4 = "ChainingMode" ascii //weight: 1
        $x_1_5 = "VirtualAlloc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 3 of ($x_1_*))) or
            ((2 of ($x_4_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_MKM_2147969897_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKM!MTB"
        threat_id = "2147969897"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b c5 48 f7 e3 48 8b c3 48 2b c2 48 d1 e8 48 03 c2 48 c1 e8 02 0f be c0 6b c8 07 44 0f b6 cb 44 2a c9}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AZD_2147970042_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AZD!MTB"
        threat_id = "2147970042"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 d0 0f b6 94 14 ?? ?? ?? ?? 30 54 05 00 48 83 c0 01 4c 39 e0 72}  //weight: 5, accuracy: Low
        $x_5_2 = {56 b5 e5 25 33 dd 3d 39 4b 94 a5 b2 35 7d 50 5e 6f 85 8b 95 ae 03 e5 4d d3 cb eb e9 08 a7 0e 68 ca bb 60 e0 4d 42 81}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_A_2147970184_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.A!AMTB"
        threat_id = "2147970184"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "re(.(gcm cu*l) -usebas https://" ascii //weight: 1
        $x_1_2 = "sal re (gcm ie?);" ascii //weight: 1
        $x_1_3 = "C:\\Users\\Work\\source\\repos\\Horinis" ascii //weight: 1
        $x_1_4 = "Horinis ltd  2026" ascii //weight: 1
        $x_1_5 = "PowerShell" ascii //weight: 1
        $x_1_6 = "ReadKey" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LVK_2147970228_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LVK!MTB"
        threat_id = "2147970228"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/run /tn \"Real\\Launch" wide //weight: 1
        $x_1_2 = "PendingDeepLink" wide //weight: 1
        $x_1_3 = ".lnk" wide //weight: 1
        $x_1_4 = "Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar\\Real.lnk" wide //weight: 1
        $x_1_5 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 1
        $x_1_6 = "Removing startup entries" wide //weight: 1
        $x_1_7 = "://download.projectreal.net/verify" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PGCH_2147970313_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PGCH!MTB"
        threat_id = "2147970313"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 8b c9 45 8b c1 b8 ?? ?? ?? ?? 41 f7 e1 41 8b c1 41 ff c1 2b c2 d1 e8 03 c2 c1 e8 ?? 6b c0 ?? 2b c8 42 0f b6 04 21 41 30 04 18 44 3b cf 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAI_2147970387_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAI!MTB"
        threat_id = "2147970387"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 0f b6 08 48 03 ca 0f b6 c1 0f b6 4c 04 ?? 41 30 49 ff 48 83 eb}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKO_2147970480_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKO!MTB"
        threat_id = "2147970480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {c1 c8 0d 48 83 c1 01 89 c2 0f b6 41 ff 44 8d 58 9f 44 8d 48 e0 41 80 fb 1a 41 0f 42 c1 0f b6 c0 01 d0 48 39 ce}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BAS_2147970755_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BAS!MTB"
        threat_id = "2147970755"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {29 18 2c 60 3c dd 13 50 c7 64 70 01 e2 e6 5d 71 9b 8a 44 07 05 11 de 95 35 c1 f5 a7 b1 3a 22 03 f1 31 f1 d9 5c ed 7c d7 4c dc 33 98 da 19 d0 ae 5c ea 8c 66 f3 b2 93 df 35 1b 4d d4 1d 68 43 c7 a4 0b 12 e2 97 45 0a 88 8a 3d af 7e 02 de ad d5 ba e6 a7 11 fa 4b c4 bd 1b b3 dc 08 a4 3a f9 d2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHU_2147970794_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHU!MTB"
        threat_id = "2147970794"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b cf 48 8d ?? ?? ?? ?? ?? 8a 84 11 ?? ?? ?? ?? 34 ?? 88 84 0d f0 01 00 00 48 ff c1 48 83 f9 ?? 75 ?? 66 89 bd 0c 02 00 00 48 8b cf 8a 84 11 ?? ?? ?? ?? 34 ?? 88 84 0d 00 04 00 00 48 ff c1 48 83 f9 ?? 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHU_2147970794_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHU!MTB"
        threat_id = "2147970794"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "my_hidden_salt_" ascii //weight: 30
        $x_20_2 = "hmeobnfnfcmkhonpfncnpgohellobmbi" ascii //weight: 20
        $x_10_3 = "jpjhicpncnooeggpkclnfbhkihpnojn" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXO_2147971008_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXO!MTB"
        threat_id = "2147971008"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 0f b6 19 41 8b c0 83 e0 1f 0f b6 ?? ?? ?? ?? ?? ?? 41 03 d2 03 d3 44 0f b6 d2 42 8a 84 ?? ?? ?? ?? ?? 41 88 01 42 88 9c ?? ?? ?? ?? ?? 45 03 c6 4d 03 ce}  //weight: 30, accuracy: Low
        $x_20_2 = {48 8b 44 24 50 c6 00 48 48 8b 44 24 50 c6 40 01 83 48 8b 44 24 50 c6 40 02 ec 48 8b 44 24 50 c6 40 03 28 48 8b 44 24 50 c6 40 04 48 48 8b 44 24 50 c6 40 05 8d}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVF_2147971216_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVF!MTB"
        threat_id = "2147971216"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {45 85 c9 0f 94 c0 31 c9 48 3b 44 24 38 0f 94 c1 31 fa 0f b6 c2 f7 d0 8d 14 01 0f bf 44 24 40 8b 4c 24 44 44 29 c0 44 01 d9 01 c8 01 c2}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPKB_2147971460_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPKB!MTB"
        threat_id = "2147971460"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "shellinit: sentinel@0x%p" ascii //weight: 10
        $x_5_2 = "VirtualAllocEx(shellcode)" ascii //weight: 5
        $x_3_3 = "sarkholes-inject-debug" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVO_2147971648_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVO!MTB"
        threat_id = "2147971648"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 85 74 01 00 00 48 98 ff 85 74 01 00 00 8b 95 74 01 00 00 69 d2 00 00 00 6e c1 ea 18 41 32 14 00 41 88 14 00 8b 85 74 01 00 00 83 f8 11 72 d0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVX_2147971674_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVX!MTB"
        threat_id = "2147971674"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "://download.projectreal.net/" ascii //weight: 1
        $x_1_2 = "://api.projectreal.net/" ascii //weight: 1
        $x_1_3 = "/run /tn \"Real\\Launch" wide //weight: 1
        $x_1_4 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 1
        $x_1_5 = "Hidden -EncodedCommand" wide //weight: 1
        $x_1_6 = "-Recurse -Force -ErrorAction SilentlyContinue" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKR_2147971768_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKR!MTB"
        threat_id = "2147971768"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 44 24 20 01 00 00 00 41 b9 40 00 00 00 41 b8 12 00 00 00 48 8d 95 10 05 00 00 48 8d 4d e0}  //weight: 20, accuracy: High
        $x_15_2 = "\\sss.bat\" start \"\" \"" ascii //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKS_2147972054_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKS!MTB"
        threat_id = "2147972054"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Injecting into Discord..." ascii //weight: 10
        $x_5_2 = "Injection failed. Retrying in 2s..." ascii //weight: 5
        $x_3_3 = "Discord process is too young, waiting for stability..." ascii //weight: 3
        $x_2_4 = "Injection already performed (mutex held by another instance)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKT_2147972122_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKT!MTB"
        threat_id = "2147972122"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b c8 b8 ad 8b db 68 f7 e9 c1 fa 0d 8b c2 c1 e8 1f 03 d0 69 c2 20 4e 00 00 2b c8 81 c1 88 13}  //weight: 20, accuracy: High
        $x_15_2 = {44 0f b6 04 10 45 84 c0 74 10 41 80 f0 7a 44 88 04 08 48 ff c0 49 3b c1}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAL_2147972399_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAL!MTB"
        threat_id = "2147972399"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b7 c1 ff c1 66 2b c2 66 83 c0 ?? 66 41 31 40 ?? 83 f9 ?? 7c}  //weight: 10, accuracy: Low
        $x_1_2 = "x64dbg" ascii //weight: 1
        $x_1_3 = "OllyDbg" ascii //weight: 1
        $x_1_4 = "IDA Pro" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPKE_2147972435_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPKE!MTB"
        threat_id = "2147972435"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 c7 04 24 00 00 00 00 65 48 8b 04 25 60 00 00 00 48 8b 40 18 48 8b 40 20 48 8b 00 48 8b 00 48 8b 40 20 48 89 04 24 48 8b 0c 24 48 b8 4c 6f 61 64 4c 69 62 72 48 89 04 24 c7 44 24 08 61 72 79 41 c6 44 24 0c}  //weight: 4, accuracy: High
        $x_3_2 = ".rcd7cb" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LVD_2147972485_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LVD!MTB"
        threat_id = "2147972485"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {34 14 88 84 15 ?? ?? 00 00 48 ff c2 48 83 ef 01 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LVD_2147972485_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LVD!MTB"
        threat_id = "2147972485"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b 45 10 01 d8 31 ca 88 10 83 45 f0 01 8b 45 f0 3b 45 14}  //weight: 10, accuracy: High
        $x_10_2 = "VirtualAlloc" ascii //weight: 10
        $x_10_3 = "VirtualProtect" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAM_2147972784_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAM!MTB"
        threat_id = "2147972784"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "manx/shells" ascii //weight: 1
        $x_1_2 = "main.key=" ascii //weight: 1
        $x_1_3 = "socket[-] %sstatusbeacon[-]" ascii //weight: 1
        $x_1_4 = {41 e1 c1 07 e6 d6 18 e6 70 61 74 68 09 63 6f 6d 6d 61 6e 64 2d 6c 69 6e 65 2d 61 72 67 75 6d 65 6e 74 73}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SU_2147972789_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SU!MTB"
        threat_id = "2147972789"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "https://bsc.blockrazor.xyz" ascii //weight: 2
        $x_1_2 = "Executor: wrote %u bytes to %s" ascii //weight: 1
        $x_1_3 = "Keccak-256 self-test FAILED" ascii //weight: 1
        $x_1_4 = "Endpoint: T_URL override" ascii //weight: 1
        $x_1_5 = "discovery payloads will be wrong" ascii //weight: 1
        $x_1_6 = "TerminalTelemetryServices" ascii //weight: 1
        $x_1_7 = "cmd.exe /c taskkill /f /im TelemetryMainUpdate.exe 2>nul" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ABTY_2147972953_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ABTY!MTB"
        threat_id = "2147972953"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 8b c0 48 8d 0d ?? ?? ?? ?? 83 e0 ?? 8a 04 08 41 32 04 30 41 88 04 18 41 ff c0 45 3b c7 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GMF_2147973024_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GMF!MTB"
        threat_id = "2147973024"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 63 d0 48 8b 45 e8 48 01 d0 0f b6 00 88 45 de 0f b6 45 de 32 45 ff 88 45 dd 8b 45 f8 48 63 d0 48 8b 45 e0 48 01 c2 0f b6 45 dd 88 02 0f b6 45 ff 83 e0 01 88 45 dc 0f b6 45 ff d1 f8 88 45 ff 80 7d dc 01 ?? ?? 0f b6 45 df 30 45 ff 0f b6 45 de 30 45 ff 83 45 f8 01 8b 45 f8 3b 45 10 0f 8c}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_YDQ_2147973571_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.YDQ!MTB"
        threat_id = "2147973571"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 c7 48 c7 40 10 00 bc 0d 00 ff 15 ?? ?? ?? ?? 48 b9 cf 3a d5 ab 85 f3 01 b8 48 31 c1 48 89 4f 08 48 31 f1 48 89 0f}  //weight: 1, accuracy: Low
        $x_1_2 = {48 89 c7 48 c7 40 10 00 bc 0d 00 ff 15 ?? ?? ?? ?? 48 b9 7a ef f3 9a 17 98 df 37 48 31 c1 48 89 4f 08 48 31 f1 48 89 0f}  //weight: 1, accuracy: Low
        $x_1_3 = {48 89 c7 48 c7 40 10 00 bc 0d 00 ff 15 ?? ?? ?? ?? 48 b9 ae d6 90 8d 39 20 7e d6 48 31 c1 48 89 4f 08 48 31 f1 48 89 0f}  //weight: 1, accuracy: Low
        $x_1_4 = {48 89 c7 48 c7 40 10 00 bc 0d 00 ff 15 ?? ?? ?? ?? 48 b9 96 d5 32 6f 72 30 f5 60 48 31 c1 48 89 4f 08 48 31 f1 48 89 0f}  //weight: 1, accuracy: Low
        $x_1_5 = {48 89 c7 48 c7 40 10 00 bc 0d 00 ff 15 ?? ?? ?? ?? 48 b9 97 ee 47 74 6e 28 62 3d 48 31 c1 48 89 4f 08 48 31 f1 48 89 0f}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Tedy_YDR_2147973572_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.YDR!MTB"
        threat_id = "2147973572"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8d 84 24 a8 00 00 00 41 0f b6 c9 48 ff c0 30 0a 48 ff c2 41 ff c8 45 85 c0}  //weight: 1, accuracy: High
        $x_1_2 = "AadDDRTaSPtyAG57er#$ad!lDKTOPLTEL78pE" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SNM_2147973578_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SNM!MTB"
        threat_id = "2147973578"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "@[*] aQRvLfyOdoswgISCYCGeKTXm resumed thread successfully." ascii //weight: 5
        $x_1_2 = "@[*] DuFExZjQFMHcmXcnPprTqeKv added routine to APC queue successfully." ascii //weight: 1
        $x_1_3 = "@[*] aqyaphZoKcXQbTwaTkKSwXTx modified permissions successfully." ascii //weight: 1
        $x_1_4 = "@[*] cnJwqoacCWIxvPRKjaMymfCG wrote decoded payload to allocated memory successfully." ascii //weight: 1
        $x_1_5 = "@[*] IFlxkiCPNeBVMUUtHdOllsuz allocated memory in the created process sucessfully." ascii //weight: 1
        $x_1_6 = "@[*] Running sandbox checks..." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAN_2147973629_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAN!MTB"
        threat_id = "2147973629"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4c 89 cf 49 29 d1 45 31 c1 48 89 ca 48 c1 e1 ?? 48 29 d1 44 31 c9 88 0c 16 48 89 d1}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AHV_2147973720_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AHV!MTB"
        threat_id = "2147973720"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 0f 60 c2 66 0f 6e da f2 0f 70 db 00 66 0f eb c3 66 0f ?? ?? ?? ?? 00 00 66 0f ?? ?? ?? ?? ?? 00 66 0f 60 ca 66 0f eb cb}  //weight: 30, accuracy: Low
        $x_20_2 = {ea c6 85 07 ?? ?? ?? ?? 0f b6 8d 07 ?? ?? ?? 0f b6 c9 89 ca ?? f2 [0-4] c1 e2 ?? 66 0f 6e c9 ?? f1 [0-4] 09 d1 48 c7 85 d8 01}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LRG_2147973742_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LRG!MTB"
        threat_id = "2147973742"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "{\"ts\":%lld,\"injector\":true}" ascii //weight: 1
        $x_2_2 = "**Telegram tdata**" ascii //weight: 2
        $x_3_3 = "stealer_info" ascii //weight: 3
        $x_4_4 = "stealer_tokens" ascii //weight: 4
        $x_5_5 = "stealer_tdata" ascii //weight: 5
        $x_6_6 = "injector_heartbeat" ascii //weight: 6
        $x_7_7 = "SELECT host_key,name,encrypted_value FROM cookies LIMIT 200" ascii //weight: 7
        $x_8_8 = "powershell -nologo -noprofile -command \"Compress-Archive -Path '" ascii //weight: 8
        $x_10_9 = {41 8b 40 fc 4d 89 41 08 d3 e8 41 89 41 1c 41 0f b6 08 83 e1 0f 4a 0f be 84 19 c0 2d 04 00 42 8a 8c 19 d0 2d 04 00 4c 2b c0 41 8b 40 fc 49 8d 50 04 4d 89 41 08 d3 e8 41 89 41 20 41 8b 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_SXP_2147973759_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXP!MTB"
        threat_id = "2147973759"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 69 c9 6d 4e c6 41 48 8d 52 01 48 81 c1 39 30 00 00 48 8b c1 48 c1 e8 10 88 42 ff 49 83 e8 01 75 de}  //weight: 30, accuracy: High
        $x_20_2 = {49 63 46 3c 45 8b c7 40 32 ff 40 32 f6 40 32 ed 41 8b df 42 8b 8c 30 88 00 00 00 46 8b 5c 31 20 46 8b 54 31 1c 4d 03 de 46 8b 4c 31 24 4d 03 d6 46 8b 7c 31 18 4d 03 ce 45 85 ff 0f 84 0e 04 00 00}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKU_2147973785_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKU!MTB"
        threat_id = "2147973785"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 4f 24 44 8b 96 88 00 00 00 49 03 c9 42 0f b7 14 41 8b 4f 1c 49 03 c9 44 8b 04 91 45 3b c2}  //weight: 20, accuracy: High
        $x_15_2 = {45 6b c9 21 41 0f b6 c0 44 03 c8 0f b6 02 84 c0}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKV_2147973790_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKV!MTB"
        threat_id = "2147973790"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {6b d2 21 0f b6 c1 03 d0 49 03 de 8a 0b}  //weight: 20, accuracy: High
        $x_15_2 = {45 6b c0 21 0f b6 c0 44 33 c0 48 ff c2}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ARS_2147973802_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ARS!MTB"
        threat_id = "2147973802"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {44 33 c1 41 c1 c8 ?? 44 03 c9 41 c1 c9 ?? f7 d2 33 d1 69 db ?? ?? ?? ?? 03 d9 4d 03 d6}  //weight: 12, accuracy: Low
        $x_8_2 = {80 b4 04 f8 02 ?? ?? ?? 49 03 c6 48 83 f8 2b}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GH_2147973826_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GH!MTB"
        threat_id = "2147973826"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {c6 85 90 03 00 00 67 80 b5 91 03 00 00 3a 80 b5 92 03 00 00 3b 80 b5 93 03 00 00 3c 80 b5 94 03 00 00 3d 80 b5 95 03 00 00 3e 80 b5 96 03 00 00 3f 80 b5 97 03 00 00 40 80 b5 98 03 00 00 41 80 b5 99 03 00 00 42}  //weight: 5, accuracy: High
        $x_1_2 = "LocalState\\WhatsApp" ascii //weight: 1
        $x_1_3 = "WhatsAppURLChat" ascii //weight: 1
        $x_1_4 = "ghost" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AE_2147973832_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AE!AMTB"
        threat_id = "2147973832"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "ScyllaHideHookCheck" ascii //weight: 3
        $x_3_2 = "VMWareVBoxRegistryCheck" ascii //weight: 3
        $x_3_3 = "WineCheck" ascii //weight: 3
        $x_3_4 = "SandboxModuleCheck" ascii //weight: 3
        $x_2_5 = "BlacklistProcessCheck" ascii //weight: 2
        $x_2_6 = "RemoteDebuggerCheck" ascii //weight: 2
        $x_2_7 = "HypervisorCheck" ascii //weight: 2
        $x_1_8 = "\\\\.\\PhysicalDrive0" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKW_2147974120_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKW!MTB"
        threat_id = "2147974120"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {44 8b c0 41 81 f0 b9 79 37 9e 41 c1 c8 09 8b d0 81 f2 e1 a7 f5 1b c1 ca 0f 8b c8 81 f1 72 f3 6e 3c c1 c9 15 35 a5 a5 a5 a5 c1 c8 1b}  //weight: 10, accuracy: High
        $x_5_2 = "Failed to read payload:" ascii //weight: 5
        $x_3_3 = "DecryptData failed:" ascii //weight: 3
        $x_2_4 = "CreateFileA failed:" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAQ_2147974348_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAQ!MTB"
        threat_id = "2147974348"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {42 88 4c 1c ?? 02 4c 04 ?? 0f b6 c9 8a 44 0c ?? 42 30 04 06 49 ff c0 eb}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKX_2147974394_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKX!MTB"
        threat_id = "2147974394"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {83 f0 c3 48 83 c2 01 88 42 ff 0f b6 02 84 c0}  //weight: 20, accuracy: High
        $x_15_2 = {83 f2 c3 48 83 c1 01 88 51 ff 0f b6 11 84 d2}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPKL_2147974548_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPKL!MTB"
        threat_id = "2147974548"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 8b 00 48 8b 00 48 8b 40 20 48 89 04 24 48 8b 0c 24 48 b8 4c 6f 61 64 4c 69 62 72 48 89 04 24 c7 44 24 08 61 72 79 41 c6 44 24}  //weight: 4, accuracy: High
        $x_3_2 = {48 89 04 24 48 8b 0c 24 48 b8 47 65 74 50 72 6f 63 41 48 89 04 24 c7 44 24 08 64 64 72 65 66 c7 44 24 0c 73 73 c6 44 24 0e}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAR_2147974831_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAR!MTB"
        threat_id = "2147974831"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {66 0f 6f 44 24 ?? 0f 57 45 ?? 66 0f 7f 44 24 ?? 66 0f 6f 4c 24 ?? 0f 57 4d ?? 66 0f 7f 4c 24 ?? 48 8d 54 24 ?? 49 8b c8 ff 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CAS_2147974833_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CAS!MTB"
        threat_id = "2147974833"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 f8 48 d3 f8 48 83 03 01 83 e0 ?? 41 30 06 49 39 ed 0f 85}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_MKY_2147975159_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKY!MTB"
        threat_id = "2147975159"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a 14 08 80 f2 5a 88 54 04 28 48 ff c0 48 83 f8 05}  //weight: 20, accuracy: High
        $x_10_2 = "IP: %s\\nCountry: %s\\nCookies: %d\\nPasswords: %d\\nWallets: %d\\nPC: %s\\nBot-ID: %s" ascii //weight: 10
        $x_5_3 = "Browsers\\Passwords\\Passwords_[%s]%s.txt" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GPKM_2147975165_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GPKM!MTB"
        threat_id = "2147975165"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 8b 00 48 8b 00 48 8b 40 20 48 89 04 24 48 8b 0c 24 48 b8 4c 6f 61 64 4c 69 62 72 48 89 04 24 c7 44 24 08 61 72 79}  //weight: 4, accuracy: High
        $x_3_2 = {48 89 04 24 48 8b 0c 24 48 b8 47 65 74 50 72 6f 63 41 48 89 04 24 c7 44 24 08 64 64 72 65 66 c7 44 24 0c 73 73 c6 44}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PAIB_2147975403_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PAIB!MTB"
        threat_id = "2147975403"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "download_file" ascii //weight: 3
        $x_3_2 = "\"command\"" ascii //weight: 3
        $x_1_3 = "\\delete_me.bat" ascii //weight: 1
        $x_1_4 = "password" ascii //weight: 1
        $x_1_5 = "hardware serial number" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_SNX_2147975411_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SNX!MTB"
        threat_id = "2147975411"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "NtAllocateVirtualMemory" ascii //weight: 1
        $x_1_2 = "NtWriteVirtualMemory" ascii //weight: 1
        $x_1_3 = "WinRAR.exe" ascii //weight: 1
        $x_2_4 = "\\APP.BIN" ascii //weight: 2
        $x_1_5 = "2795226556" ascii //weight: 1
        $x_1_6 = "5a434d45081d195b5a425719405a4756575a1b55" ascii //weight: 1
        $x_4_7 = "feidu" ascii //weight: 4
        $x_1_8 = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CX_2147975992_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CX!MTB"
        threat_id = "2147975992"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b7 01 48 63 c0 48 8b 4d ?? 48 31 c1 48 89 4d ?? 48 8b 45 ?? 48 b9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CX_2147975992_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CX!MTB"
        threat_id = "2147975992"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "certutil -hashfile \"" ascii //weight: 5
        $x_5_2 = "Sent to:" ascii //weight: 5
        $x_5_3 = "Data sent :" ascii //weight: 5
        $x_5_4 = "Response :" ascii //weight: 5
        $x_5_5 = "\\Microsoft\\WindowsCache" ascii //weight: 5
        $x_5_6 = "rundll32.exe \"%s\",RunWorker" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GVBC_2147976242_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GVBC!MTB"
        threat_id = "2147976242"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "api.nitromod.net" ascii //weight: 1
        $x_1_2 = "/verify/v1/nitromod?key=" ascii //weight: 1
        $x_1_3 = "windbgx.exe" ascii //weight: 1
        $x_1_4 = "fiddler.exe" ascii //weight: 1
        $x_1_5 = "x64dbg.exe" ascii //weight: 1
        $x_1_6 = "processhacker.exe" ascii //weight: 1
        $x_1_7 = "millennium.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SZA_2147976256_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SZA!MTB"
        threat_id = "2147976256"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cmd.exe /c chcp 65001 >nul && %s" ascii //weight: 1
        $x_1_2 = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"%s\"" ascii //weight: 1
        $x_1_3 = "%s\\~msn%s.tmp" ascii //weight: 1
        $x_5_4 = "c2.freemasonry.dev" ascii //weight: 5
        $x_2_5 = "C:\\TEMP\\~msnDEV-9b1074032ec4c387.tmp" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_ABTK_2147976399_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.ABTK!MTB"
        threat_id = "2147976399"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {45 0f b6 d2 42 8a 1c 06 89 d6 c1 ee 08 41 6b fa 7d 40 00 de 41 89 da 41 28 fa 45 00 ca 44 89 d3 80 e3 3f 40 00 f3 42 30 1c 18 49 ff c3 41 80 c1 11 81 c2}  //weight: 5, accuracy: High
        $x_5_2 = {89 ca 83 e2 1f 8a 54 14 30 30 c2 41 30 14 0e 48 ff c1 04}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SXQ_2147976530_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SXQ!MTB"
        threat_id = "2147976530"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_40_1 = {41 81 3a 2e 74 65 78 75 4e 41 80 7a 04 74 75 47 45 8b 42 0c 45 8b 5a 08 4c 03 c7 41 83 fb 02 76 36 ?? 02 00 00 00}  //weight: 40, accuracy: Low
        $x_10_2 = {41 0f b7 c2 41 0f b7 0c 46 44 0f b7 04 43 8d 41 bf 66 83 f8 19 8d 51 20 41 8d 40 bf 66 0f 47 d1 66 83 f8 19 41 8d 48 20 66 41 0f 47 c8 66 3b ca}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_SVD_2147976614_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.SVD!MTB"
        threat_id = "2147976614"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8a 04 02 84 c0 74 04 34 ?? 88 01 42 3b 54 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_EVN_2147976619_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.EVN!MTB"
        threat_id = "2147976619"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {45 33 c0 33 d2 33 c9 ff 15 ?? ?? ?? ?? cc 48 8b d6 e8 ?? ?? ?? ?? 4c 8b c5 49 8b d5 49 8b ce e8 ?? ?? ?? ?? 41 c6 04 2e 00 48 89 3e 48 8b c6 4c 8b 74 24 38 48 8b 7c 24 40 48 8b ac 24 80 00 00 00 4c 8b 7c 24 30 48 83 c4 48 41 5d 41 5c 5e 5b c3}  //weight: 6, accuracy: Low
        $x_2_2 = ".?AVHypervisorCheck@@" ascii //weight: 2
        $x_2_3 = ".?AVSandboxModuleCheck@@" ascii //weight: 2
        $x_2_4 = ".?AVRemoteDebuggerCheck@@" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_6_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_MKZ_2147976799_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.MKZ!MTB"
        threat_id = "2147976799"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "[*] Extracting embedded driver to:" ascii //weight: 15
        $x_10_2 = "[*] Executing NtLoadDriver..." ascii //weight: 10
        $x_5_3 = "Global\\MyUniqueApp_SingleInstance" wide //weight: 5
        $x_3_4 = "DisableAntiSpyware" ascii //weight: 3
        $x_2_5 = "DisableRealtimeMonitoring" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BV_2147978413_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BV!MTB"
        threat_id = "2147978413"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {66 0f 67 d2 41 8d 42 ?? 66 0f 67 c9 66 0f 67 d2 0f 57 c8 66 0f 7e 49 ?? 66 0f 6e c2 0f 57 d0 66 0f 7e 51}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PAHS_2147979909_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PAHS!MTB"
        threat_id = "2147979909"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 8a 0c 04 80 f1 7f 41 88 0c 07 48 ff c0 49 39 c5 75 ed}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PAE_2147980085_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PAE!MTB"
        threat_id = "2147980085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 8d 51 01 44 0f b6 ca 0f b6 d2 0f b6 44 14 70 42 8d 0c 10 44 0f b6 d1 0f b6 c9 44 0f b6 5c 0c 70 44 88 5c 14 70 88 44 0c 70 02 44 14 70 0f b6 c0 0f b6 44 04 70 43 30 04 04 49 83 c0 01 4d 39 e8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_YBS_2147980163_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.YBS!MTB"
        threat_id = "2147980163"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8b c8 8b d7 e8 ?? ?? ?? ?? 48 8d 0c 3b 0f b6 d0 30 11 ff c7 3b}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PAF_2147980734_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PAF!MTB"
        threat_id = "2147980734"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4c 89 ca 81 e2 ff 03 00 00 41 0f bf 94 54 68 01 00 00 85 d2 0f 88 48 10 00 00 41 89 d0 41 c1 f8 09 44 89 c1 41 88 06 44 29 c3 49 d3 e9 f6 c6 01 0f 85 26 17 00 00 48 89 f0 41 88 56 01 49 83 c6 02 48 29 f8 48 83 f8 03 0f 8e 7c 17 00 00 48 8b 44 24 30 4c 29 f0 48 83 f8 01}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_P_2147980778_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.P!MTB"
        threat_id = "2147980778"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "71"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "gnfxzte.rkr" ascii //weight: 10
        $x_10_2 = "cebprffunpxre.rkr" ascii //weight: 10
        $x_10_3 = "cebprkc.rkr" ascii //weight: 10
        $x_10_4 = "cebprkc64.rkr" ascii //weight: 10
        $x_10_5 = "cebprkchv.rkr" ascii //weight: 10
        $x_10_6 = "pbervasb.rkr" ascii //weight: 10
        $x_10_7 = "tchivrj.rkr" ascii //weight: 10
        $x_1_8 = "Chrome Browser Service" ascii //weight: 1
        $x_1_9 = "Google Chrome Update" ascii //weight: 1
        $x_1_10 = "Chrome Update Host" ascii //weight: 1
        $x_1_11 = "Chrome Browser Agent" ascii //weight: 1
        $x_1_12 = "Google Update Host" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((7 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_AR_2147980991_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AR!MTB"
        threat_id = "2147980991"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4d 89 ca 83 c0 01 41 83 c0 01 49 d3 ea 44 30 12 48 83 c2 01 83 f8}  //weight: 10, accuracy: High
        $x_10_2 = {4d 89 da 83 c2 01 83 c0 01 49 d3 ea 47 30 54 0d 00 83 fa 07}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Tedy_AR_2147980991_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AR!MTB"
        threat_id = "2147980991"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f3 0f 6f 0c 03 83 c0 ?? 0f 57 c8 0f 56 d9 f3 0f 6f 0c 0b f3 0f 6f 84 0d ?? ?? ?? ?? 0f 57 c8 0f 56 d1 3d}  //weight: 5, accuracy: Low
        $x_10_2 = "ioyotirfkgjgjgj.log" ascii //weight: 10
        $x_2_3 = "for /F \"tokens=*\" %%x in ('wevtutil.exe el') DO wevtutil.exe cl \"%%x" ascii //weight: 2
        $x_3_4 = "del /s /f /q \"%APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BC_2147981035_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BC!MTB"
        threat_id = "2147981035"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 4b 08 45 31 c9 48 c7 44 24 ?? ?? ?? ?? ?? 41 b8 01 00 00 00 c7 44 24 ?? ?? ?? ?? ?? ba [0-4] c7 44 24 ?? ?? ?? ?? ?? ff 15}  //weight: 2, accuracy: Low
        $x_1_2 = "shellcode.bin" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LV_2147981334_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LV!MTB"
        threat_id = "2147981334"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {45 0f b6 c0 46 0f b6 14 01 44 88 14 01 42 88 14 01 02 14 01 0f b6 d2 0f b6 04 11 41 30 01 49 83 c1 ?? 4d 39 cb 75}  //weight: 10, accuracy: Low
        $x_9_2 = {41 0f b6 14 02 44 31 ca 88 14 01 48 83 c0 ?? 49 39 c0 75}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AQ_2147981519_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AQ!MTB"
        threat_id = "2147981519"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 8b c2 49 c1 e8 ?? 4c 33 c2 4d 0f af c3 4d 8b c8 49 c1 e9 ?? 4d 31 c1 c1 e1 03 80 f1 38 4d 89 c8 49 d3 e8 46 30 04 16 49 ff c2 4d 3b d7 75 c0}  //weight: 5, accuracy: Low
        $x_5_2 = {49 8b c2 48 c1 e8 ?? 4c 31 d0 48 0f af c7 44 89 c1 4c 8b e0 49 d3 ec 8b d1 48 01 da 49 31 c4 49 0f af d4 48 8b c2 48 c1 e8 ?? 48 31 d0 31 d2 48 f7 f6 8a 44 34}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BF_2147981524_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BF!MTB"
        threat_id = "2147981524"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "peridot.dll" ascii //weight: 1
        $x_1_2 = "Citrine Desktop Utility" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_G_2147981773_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.G!MTB"
        threat_id = "2147981773"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 29 d1 41 d3 e1 45 09 c8 44 88 44 24 ?? 0f b6 44 24 ?? 0f b6 4c 24 ?? 31 c1 88 4c 24 ?? 8a 44 24}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_G_2147981773_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.G!MTB"
        threat_id = "2147981773"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {44 8d 04 92 47 8d 04 80 41 01 d0 44 89 f2 44 29 c2 80 c2 ?? 88 94 0c f0 00 00 00 48 ff c1 48 39 c8 75}  //weight: 30, accuracy: Low
        $x_20_2 = {44 89 f1 d1 e9 ba ?? ?? ?? ?? 48 0f af d1 48 c1 ea ?? 89 d1 c1 e1 ?? 01 d2 29 ca 01 d0 05}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AW_2147981994_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AW!MTB"
        threat_id = "2147981994"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {89 c1 c1 e1 0d 31 c8 89 c1 c1 e9 11 31 c8 89 c1 c1 e1 05 31 c8 89 d1 ff c2 44 8a 04 0e 41 31 c0 44 88 04 0b eb}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PD_2147982057_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PD!MTB"
        threat_id = "2147982057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "TFdYajVuqpF08CWmg.IB2UtChofb9oYXnqrx2QfSm3Tre2TABR6QhH-Q1lp0PFYPi0tmDgg.RqbKTd5m" ascii //weight: 5
        $x_5_2 = "NLHA10rRyC49yrUOMf0cOmDokpJ8eeZ2UNXBA1xlhN9axtYB2rNDv.hjTiaprl95Cfiv3ieOXhlwK_KO" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PD_2147982057_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PD!MTB"
        threat_id = "2147982057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "w0lr5cwlnjrl67n5qwjfc7urvnhhn3tsnrsbs05twnttum-ne2bu43yhl3m377wkuwfsu92kckstmxeb" ascii //weight: 5
        $x_5_2 = "8j45v3euiuso15bd88mtmco5ksqkgq34ihtk7ssyfc4avs5m43f7_odvudeyz1v8zdpk4syl7fqa34au" ascii //weight: 5
        $x_5_3 = "RQxmB2WWKwYY_8HIF_-5OSXr6zzc_XIbZnR0DhbSOtGjlSSN-E6rrcP28ZMsUCy1oz16Vp_vAmhwKZCS" ascii //weight: 5
        $x_5_4 = "glja9a11uygkayzrb3uvc76u706sy3ja_lvp55njhd5c8dsre45dss1ga88ug9k65_dx9kr5q811q6ff" ascii //weight: 5
        $x_5_5 = "y0o4u22f3b6b9seikbu27lwxlhb6xka9uvt5r4yktbs29klyojbet-5yzy9qv3h43eqe7q4s6vcmeblq" ascii //weight: 5
        $x_5_6 = "w5zo1cirz_u11w5ocxyg1k4siamza3vkfl4a5jpxf7awarecfwrbw7upolgp8x_zjqfgsca8sactwphz" ascii //weight: 5
        $x_5_7 = "hWqO92j1g7A-6pxdI6uncS9MxJOVX_EdhpddiC187RWiggqnwCD-_V8jWwgfxzogiSYOAVbcrpmi3BMl" ascii //weight: 5
        $x_5_8 = "3ax50tm9f3rf6k74cc1tks9e4n1r84y_hf940ku3khjr9k6jl9xdpeqtsxv4j1fm_pg1vee5pez3sdez" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Win64_Tedy_E_2147982170_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.E!MTB"
        threat_id = "2147982170"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 89 c2 83 e2 ?? 0f b6 34 11 31 c6 41 30 34 04 48 83 c0 01 4c 39 e8 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AS_2147982171_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AS!MTB"
        threat_id = "2147982171"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4c 8b da 49 c1 e3 0d 4c 33 da 4d 8b cb 49 c1 e9 07 4d 31 d9 4c 89 ca 48 c1 e2 11 4c 31 ca 4c 8b da 4c 0f af d8 4d 31 d3 c1 e1 03 4d 8b cb 80 f1 38 49 d3 e9 46 30 0c 06 49 ff c0 49 3b f8 75 b7}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BS_2147982272_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BS!MTB"
        threat_id = "2147982272"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 0f b6 14 03 48 89 c1 89 df 83 e1 0f 44 31 ca 32 14 0e 89 c1 41 83 c1 3d 83 e1 07 d3 ef 31 fa 41 88 14 00 48 83 c0 01 49 39 c2 75}  //weight: 2, accuracy: High
        $x_1_2 = "\"name\":\"Token\"" ascii //weight: 1
        $x_1_3 = "\"name\":\"Email\"" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_F_2147982397_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.F!MTB"
        threat_id = "2147982397"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 14 06 31 ea 88 14 03 48 83 c0 01 49 39 c0 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_F_2147982397_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.F!MTB"
        threat_id = "2147982397"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {47 0f b6 0c 01 41 89 ca 41 83 e2 ?? 47 0f b6 14 02 44 32 4c 11 ff 44 32 14 11 44 88 4c 01 ff 44 88 14 01 48 83 c1 ?? 48 81 f9 ?? ?? 00 00 75}  //weight: 30, accuracy: Low
        $x_30_2 = {44 8d 49 ff 41 83 e1 ?? 47 0f b6 0c 01 44 32 4c 11 ff 44 88 4c 01 ff 48 81 f9 ?? ?? 00 00 74 ?? 41 89 c9 41 83 e1 ?? 47 0f b6 0c 01 44 32 0c 11 44 88 0c 01 48 83 c1 ?? eb}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Tedy_H_2147982661_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.H!MTB"
        threat_id = "2147982661"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 ff c0 48 83 f8 ?? 75 ?? b8 ?? 00 00 00 8a 4c 05 ?? 30 4c 05 ?? 48 ff c0 48 83 f8 ?? 75 ?? b8 ?? 00 00 00 8a 4c 05 ?? 30 4c 05 ?? 48 ff c0 48 83 f8 ?? 75}  //weight: 10, accuracy: Low
        $x_1_2 = "src\\loadpe_child.rs" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LH_2147982737_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LH!MTB"
        threat_id = "2147982737"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b d0 83 e2 07 8a 94 14 88 00 00 00 30 14 07 48 ff c0 48 3b c5 75}  //weight: 1, accuracy: High
        $x_1_2 = {89 c2 83 e2 07 8a 94 14 88 00 00 00 41 30 14 06 48 ff c0 49 3b c5 75}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Tedy_PA_2147982799_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PA!MTB"
        threat_id = "2147982799"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "gnfxzte.rkr" ascii //weight: 1
        $x_1_2 = "cebprffunpxre.rkr" ascii //weight: 1
        $x_1_3 = "cebprkc.rkr" ascii //weight: 1
        $x_1_4 = "cebprkc64.rkr" ascii //weight: 1
        $x_1_5 = "cebprkchv.rkr" ascii //weight: 1
        $x_1_6 = "pbervasb.rkr" ascii //weight: 1
        $x_1_7 = "tchivrj.rkr" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BN_2147982920_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BN!MTB"
        threat_id = "2147982920"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "ChromeUpdateState.dat" ascii //weight: 1
        $x_2_2 = "\"version\":\"131.0.6778.%d\",\"state\":\"idle\",\"last_check\":%lld,\"checks\":%lu,\"cpu\":%d" ascii //weight: 2
        $x_1_3 = {89 c1 81 e1 ?? ?? 00 00 01 c9 f7 d9 01 c8 05}  //weight: 1, accuracy: Low
        $x_1_4 = {89 c1 80 e1 ?? 00 c9 28 c8 04}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AZ_2147983129_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AZ!MTB"
        threat_id = "2147983129"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b6 c0 31 d8 41 88 04 0a 48 98 41 88 0c 03 48 83 c1}  //weight: 2, accuracy: High
        $x_10_2 = "schtasks /Create /TN WinUpd /TR \"\\\"%s\\\"\" /SC ONLOGON /RL LIMITED /F" ascii //weight: 10
        $x_6_3 = "%s\\svc_%s.exe" ascii //weight: 6
        $x_4_4 = "swag.%s.exe" ascii //weight: 4
        $x_8_5 = {37 00 37 00 2e 00 32 00 33 00 39 00 2e 00 31 00 [0-10] 31 00}  //weight: 8, accuracy: Low
        $x_8_6 = {37 37 2e 32 33 39 2e 31 [0-10] 31}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_8_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 2 of ($x_8_*) and 1 of ($x_6_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Tedy_AU_2147983183_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AU!MTB"
        threat_id = "2147983183"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 39 fe 0f 84 ?? ?? ?? ?? 89 f9 83 e1 1f 8a 0c 11 32 0c 38 88 0c 3b 48 ff c7 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_I_2147983505_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.I!MTB"
        threat_id = "2147983505"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 0f b6 ca 41 0f b7 c2 80 e1 ?? 4d 8d 49 02 c0 e1 ?? 48 8b d3 48 d3 ?? 49 ff c2 66 43 33 54 0b fe 6b c8 11 66 03 cf 66 33 d1 66 41 89 51 fe 4d 3b d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AY_2147983807_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AY!MTB"
        threat_id = "2147983807"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 0f b6 1c 06 45 30 1c 02 48 83 c0 01 4c 39 c8 72}  //weight: 5, accuracy: High
        $x_10_2 = {41 89 c7 01 c0 41 c0 ff 07 41 83 e7 1b 44 31 f8 44 31 d8 88 41 fe 0f b6 42 ?? 32 42 ff 41 89 c3 01 c0 41 c0 fb 07 41 83 e3 1b 44 31 d8 44 31 e8 88 41 ff 48 8d 44 24 ?? 48 39 d0 0f 85}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_PAG_2147984854_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.PAG!MTB"
        threat_id = "2147984854"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {98 5c e4 7e 0a 25 49 bb 1f b8 24 b8 be 91 7b a2 53 9c 91 ac}  //weight: 1, accuracy: High
        $x_1_2 = "GetEnvironmentVariableW" ascii //weight: 1
        $x_1_3 = "FindResourceW" ascii //weight: 1
        $x_1_4 = "VirtualProtect" ascii //weight: 1
        $x_1_5 = "WriteFile" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_DM_2147984909_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.DM!MTB"
        threat_id = "2147984909"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "sfsqofsjqjfsqdnsqnfdsqoif" ascii //weight: 1
        $x_1_2 = {4d 8b c8 4c 8b c2 8b d1 33 c9}  //weight: 1, accuracy: High
        $x_2_3 = "CallNextHookEx" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_CV_2147984911_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.CV!MTB"
        threat_id = "2147984911"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {41 0f b6 c8 42 0f b6 0c 29 43 30 0c 07 41 8d 48 01 0f b6 c9 42 0f b6 0c 29 43 30 4c 07 01 49 83 c0 02 4c 39 c0 75}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_J_2147985140_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.J!MTB"
        threat_id = "2147985140"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 89 e8 44 89 ea 48 0f af c1 48 c1 e8 ?? 8d 04 40 c1 e0 ?? 29 c2 41 0f b6 04 10 42 30 04 2b 49 83 c5 01 4c 39 ee 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_AV_2147985162_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.AV!MTB"
        threat_id = "2147985162"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 89 c1 83 e1 ?? 0f b6 0c 0a 41 32 0c 04 88 4c 07 ?? 48 83 c0 01 4c 39 c0 75 ?? 48 63 ee 4c 8b 25 ?? ?? ?? ?? 48 89 fe eb 10}  //weight: 5, accuracy: Low
        $x_3_2 = {89 c1 83 c0 01 83 e1 07 0f b6 4c 0d ?? 30 4a ?? 48 83 c2 01 41 39 c0 7f}  //weight: 3, accuracy: Low
        $x_2_3 = "Global\\SvcTelemetryBeacon" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BW_2147985264_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BW!MTB"
        threat_id = "2147985264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "AmsiOpenSession" ascii //weight: 2
        $x_2_2 = "AmsiScanBuffer" ascii //weight: 2
        $x_2_3 = "%ws\\%ws\\%ws\\%ws.dll" ascii //weight: 2
        $x_3_4 = "PowerChell" ascii //weight: 3
        $x_1_5 = "FindFirstFileW" ascii //weight: 1
        $x_1_6 = "AppDomain->Load_3" ascii //weight: 1
        $x_1_7 = "MethodInfo->Invoke_3" ascii //weight: 1
        $x_1_8 = "VirtualProtectEx" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_2147985339_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy!atmn"
        threat_id = "2147985339"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[run] ERROR: png.dat missing (place next to dbgeng.dll)" ascii //weight: 3
        $x_3_2 = "Phase 3 : Resolving SSNs (Hell's Gate)..." ascii //weight: 3
        $x_3_3 = "Phase 9 : Checking payload encryption..." ascii //weight: 3
        $x_3_4 = "[run] shellcode returned (unexpected if payload is OK)" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_LA_2147985485_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.LA!MTB"
        threat_id = "2147985485"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "] Error while loading input driver file, NTSTATUS (0x%lX)" ascii //weight: 1
        $x_2_2 = "[+] Resolving kernel import for input driver" ascii //weight: 2
        $x_3_3 = "] Cannot write payload to the registry, abort" ascii //weight: 3
        $x_4_4 = "KDUSetupShellCode" ascii //weight: 4
        $x_5_5 = "[+] Victim driver map attempt %lu of %lu" ascii //weight: 5
        $x_6_6 = "[+] Victim driver loaded, handle %p" ascii //weight: 6
        $x_7_7 = "[+] Run shellcode" ascii //weight: 7
        $x_8_8 = "] Shellcode did not trigger the event within two seconds." ascii //weight: 8
        $x_9_9 = "] Error building the ready event handle, abort" ascii //weight: 9
        $x_10_10 = "[+] Process with PID %llu opened (PROCESS_QUERY_LIMITED_INFORMATION)" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_GV_2147985498_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.GV!MTB"
        threat_id = "2147985498"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0f b6 4c 24 ?? 48 83 c2 01 32 4a ff 49 83 c0 01 41 88 48 ?? 4c 39 ca 75}  //weight: 4, accuracy: Low
        $x_3_2 = {0f b6 54 24 ?? 30 10 48 83 c0 01 48 39 c8 75}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_XV_2147985544_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.XV!MTB"
        threat_id = "2147985544"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {4d 8d 04 14 49 39 c8 73 ?? 44 8a 44 14 ?? 44 30 04 17 48 ff c2 eb}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Tedy_BU_2147985811_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tedy.BU!MTB"
        threat_id = "2147985811"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tedy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 [0-15] 2e 00 62 00 69 00 6e 00}  //weight: 2, accuracy: Low
        $x_2_2 = {43 3a 5c 57 69 6e 64 6f 77 73 5c 54 65 6d 70 5c [0-15] 2e 62 69 6e}  //weight: 2, accuracy: Low
        $x_2_3 = "EXECret NULL -> abort map" ascii //weight: 2
        $x_1_4 = "CreateFileA" ascii //weight: 1
        $x_2_5 = "CreateThread" ascii //weight: 2
        $x_2_6 = "VirtualProtect" ascii //weight: 2
        $x_1_7 = "WriteFile" ascii //weight: 1
        $x_2_8 = "MAIN loop start (keepalive)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((5 of ($x_2_*) and 2 of ($x_1_*))) or
            ((6 of ($x_2_*))) or
            (all of ($x*))
        )
}

