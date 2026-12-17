rule Trojan_Win64_Ulise_NE_2147830317_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.NE!MTB"
        threat_id = "2147830317"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "@USVWATAUAVAWH" ascii //weight: 4
        $x_4_2 = "Px&FP0" ascii //weight: 4
        $x_3_3 = "trillian.exe" ascii //weight: 3
        $x_3_4 = "spawned.exe" ascii //weight: 3
        $x_1_5 = "GetTickCount64" ascii //weight: 1
        $x_1_6 = "OpenProcess" ascii //weight: 1
        $x_1_7 = "DefWindowProcA" ascii //weight: 1
        $x_1_8 = "GetClipboardData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AP_2147831293_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AP!MTB"
        threat_id = "2147831293"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {f6 d2 32 54 04 30 41 32 d0 44 03 c7 41 88 11 4c 03 cf 45 3b c2 7c}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_MA_2147840704_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.MA!MTB"
        threat_id = "2147840704"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {80 64 37 f8 f7 67 8d 4f 06 48 89 4e f8 31 c0 88 05 f7 2c 17 00 48 89 1e 48 89 46 18 c7 46 20 01 00 00 00 48 89 73 28 48 8d 46 30 0f b7 4b 02 48 8d 14 01 48 89 53 18 48 01 f7 48 29 cf}  //weight: 5, accuracy: High
        $x_2_2 = "great5" ascii //weight: 2
        $x_1_3 = "DllInstall" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_DS_2147852095_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.DS!MTB"
        threat_id = "2147852095"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 8b c2 49 f7 e1 49 8b c1 48 2b c2 48 d1 e8 48 03 c2 48 c1 e8 05 0f be c0 6b c8 35 41 0f b6 c1 2a c1 04 31 42 30 44 0c 08 49 ff c1 49 83 f9 06 72}  //weight: 1, accuracy: High
        $x_1_2 = {71 58 40 71 5b 54 42 68 6e 0b 65 78 3c 00 00 00 71 58 40 51 5b 54 42 37 72 61 6d 63 5d 59 5a 56 4a 66 79 5a 4e 62 7d 3f 60 58 5e 5f 55 47 16 64 5d 5a 4f 49 55 49 47 1f 03 20 30 43 00 00 00 00 72 61 6d 75 5b 5a 52 68 6c 4b 4f 58 57 62}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_GMX_2147893318_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.GMX!MTB"
        threat_id = "2147893318"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 63 04 24 48 8b 4c 24 28 0f be 04 01 89 44 24 04 8b 04 24 99 b9 3b 00 00 00 f7 f9 8b c2 83 c0 3a 8b 4c 24 04 33 c8 8b c1 48 63 0c 24 48 8b 54 24 20 88 04 0a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_A_2147906573_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.A!MTB"
        threat_id = "2147906573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {e6 4f d2 2a 26 48 28 6e 16 a3 ?? ?? ?? ?? ?? ?? ?? ?? 32 50 b9 30 55 d9 54 8a d4}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_A_2147906573_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.A!MTB"
        threat_id = "2147906573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {48 63 44 24 50 48 8b 4c 24 60 0f be 04 01 83 c0 20 89 84 24 88}  //weight: 15, accuracy: High
        $x_3_2 = "CopyFileA(selfDll)" ascii //weight: 3
        $x_2_3 = "CopyFileA(hostExe)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_A_2147906573_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.A!MTB"
        threat_id = "2147906573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8d 44 24 58 0f 57 05 ?? ?? ?? ?? 45 33 c9 f3 0f 7f 44 24 58 c6 44 24 68 5a 33 d2 80 70 10 5a 48 c7 c1 ff ff ff ff 48 8d 44 24 58 41 b8 04 00 00 00 48 89 44 24 28 c7 44 24 20 14 00 00 00 ff 15}  //weight: 30, accuracy: Low
        $x_20_2 = {44 8b c0 4c 03 c7 41 80 38 0f 75 12 8d 48 01 80 3c 0f 05 75 09 8d 48 02 80 3c 0f c3 74 1a}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AI_2147917654_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AI!MTB"
        threat_id = "2147917654"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {2b ca 41 f7 e3 80 c1 ?? 43 30 0c 02 c1 ea 03 8d 0c 92 03 c9 44 3b d9 4d 0f 44 cd 41 ff c3 49 ff c2 44 3b de 7c}  //weight: 2, accuracy: Low
        $x_2_2 = {f7 e9 03 d1 c1 fa 08 8b c2 c1 e8 1f 03 d0 b8}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_NS_2147923057_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.NS!MTB"
        threat_id = "2147923057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8b 08 48 89 4a 18 48 8b 00 48 89 45 f8 48 83 f8 00 0f 84 ?? ?? ?? ?? 48 8b 45 f8 48 8b 4d d8 48 89 48 20 48 8b 45 d0}  //weight: 3, accuracy: Low
        $x_2_2 = {48 8b 45 d0 48 8b 55 d8 48 83 c4 20 4c 8b 01 4c 89 45 e0 48 8b 49 08 48 89 4d e8 48 c7 42 20 00 00 00 00 48 05 68 08 00 00 49 c1 e0 08 4c 01 c0 48 c1 e1 03 48 01 c8}  //weight: 2, accuracy: High
        $x_1_3 = "RegQueryInfoKeyW" ascii //weight: 1
        $x_1_4 = "SleepConditionVariable" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AMCP_2147927577_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AMCP!MTB"
        threat_id = "2147927577"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "http://176.111.174.140/bin/bot64.bin" ascii //weight: 10
        $x_3_2 = "ProcessHacker.exe" ascii //weight: 3
        $x_3_3 = "procexp64.exe" ascii //weight: 3
        $x_3_4 = "x64dbg.exe" ascii //weight: 3
        $x_3_5 = "autoruns.exe" ascii //weight: 3
        $x_1_6 = "Netflix Checker.exe" ascii //weight: 1
        $x_1_7 = "Application Data\\sysappec.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 2 of ($x_3_*) and 2 of ($x_1_*))) or
            ((1 of ($x_10_*) and 3 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Ulise_ARAZ_2147928717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.ARAZ!MTB"
        threat_id = "2147928717"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {83 e9 55 f7 e9 c1 fa 03 8b c2 c1 e8 1f 03 d0 6b d2 1a 2b ca 80 c1 61 41 88 09}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AUL_2147941838_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AUL!MTB"
        threat_id = "2147941838"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 fc 48 63 d0 48 8b 45 e0 48 01 d0 0f b6 10 8b 45 fc 48 63 c8 48 8b 45 e0 48 01 c8 83 f2 55 88 10}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_ARAX_2147956093_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.ARAX!MTB"
        threat_id = "2147956093"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_8_1 = {8a 54 24 57 30 14 06 48 ff c0 39 c1 7d f2}  //weight: 8, accuracy: High
        $x_2_2 = {41 8a 14 00 32 14 01 48 ff c0 88 54 18 ff 48 83 f8 20 75 ec}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_ARAX_2147956093_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.ARAX!MTB"
        threat_id = "2147956093"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 89 c1 41 83 e1 07 47 8a 0c 0a 44 32 0c 01 44 88 0c 02 48 ff c0 41 39 c0 7f e5}  //weight: 2, accuracy: High
        $x_2_2 = {89 c8 99 41 f7 fa 48 63 d2 41 8a 04 13 32 04 0b 41 88 04 09 48 ff c1 41 39 c8 7f e4}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Ulise_LM_2147957473_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.LM!MTB"
        threat_id = "2147957473"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {40 00 00 40 6c 6c 76 6d 6d 73 76 63 00 e0 06 00 00 50 06 00 00 e0 06 00 00 cc 05 00}  //weight: 20, accuracy: High
        $x_10_2 = {c8 a3 30 00 8c 00 00 00 00 10 31 00 08 6d 01 00 00 e0 05 00 ec 34 00 00}  //weight: 10, accuracy: High
        $x_5_3 = {2e 66 70 74 61 62 6c 65 00 10 00 00 00 20 06}  //weight: 5, accuracy: High
        $x_2_4 = {90 74 20 00 30 00 00 00 a4 f9 30 00 40 01}  //weight: 2, accuracy: High
        $x_3_5 = {64 86 0c 00 5c b2 f0 68 00 00 00 00 00 00 00 00 f0 00 22 00}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AHB_2147957980_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AHB!MTB"
        threat_id = "2147957980"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {c6 85 8a 00 00 00 48 c6 85 8b 00 00 00 83 c6 85 8c 00 00 00 c4 c6 85 8d 00 00 00 28 c6 85 8e 00 00 00 c3}  //weight: 30, accuracy: High
        $x_20_2 = "Decrypting DLL with XOR key" ascii //weight: 20
        $x_10_3 = "[KeyGet] Reflective injection successful" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AHC_2147958925_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AHC!MTB"
        threat_id = "2147958925"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {42 8a 44 04 30 40 f6 c4 ?? 31 d0 42 88 04 01 66 44 0f ab f8 49 0f bf c3 e9 ?? ?? ?? ?? 69 c2 ?? ?? ?? ?? e9}  //weight: 30, accuracy: Low
        $x_20_2 = {66 41 0f be d0 d3 d2 89 c2 83 e2 ?? f5 f9 8a 14 11 f5 f7 c3 ?? ?? ?? ?? 30 14 03 e9}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AHC_2147958925_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AHC!MTB"
        threat_id = "2147958925"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {31 d0 42 88 04 01 fe cc 41 8a c0 69 c2 ?? ?? ?? ?? 49 ff c0 2b d2 41 f7 f1 49 83 f8}  //weight: 30, accuracy: Low
        $x_20_2 = {42 8a 44 04 24 31 d0 42 88 04 01 69 c2 ?? ?? ?? ?? e9 ?? ?? ?? ?? 49 ff c0 f8 31 d2 f9 41 f7 f1 41 85 d1 49 81 fb ?? ?? ?? ?? e9}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_ARR_2147961961_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.ARR!MTB"
        threat_id = "2147961961"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {0f b6 04 01 33 44 24 28 8b 4c 24 20 48 8b 54 24 68 88 04 0a}  //weight: 6, accuracy: High
        $x_4_2 = {48 8b 4c 24 60 8b 49 1c 03 08 8b c1 99 81 e2}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_SX_2147963019_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.SX!MTB"
        threat_id = "2147963019"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {33 d2 48 8d 4c 24 ?? ff d3 48 8b 9c 24 ?? ?? ?? ?? b8 01 00 00 00 99 f7 ff 48 8b bc 24 ?? ?? ?? ?? 48 8b 8c 24 ?? ?? ?? ?? 48 33 cc e8}  //weight: 10, accuracy: Low
        $x_40_2 = "schtasks /create /tn \"update-systask\" /tr \"\\\"cmd.exe\\\" \\\"/c powershell -EncodedCommand" ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AH_2147963036_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AH!MTB"
        threat_id = "2147963036"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b c8 33 d2 48 63 c5 ff c5 48 f7 f1 42 8a 04 32 30 06 48 ff c6 8b 05 ?? ?? ?? ?? 3b e8 72}  //weight: 30, accuracy: Low
        $x_30_2 = {48 2b c8 0f b6 84 19 ?? ?? ?? ?? 41 30 00 41 ff c1 4d 8d 40 ?? 8b 0d ?? ?? ?? ?? 44 3b c9 72}  //weight: 30, accuracy: Low
        $x_20_3 = "%LOCALAPPDATA%\\resources\\upd.asar" ascii //weight: 20
        $x_10_4 = "5.6.4p4r7181.wd_241230_730667480723" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_20_*) and 1 of ($x_10_*))) or
            ((2 of ($x_30_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Ulise_JH_2147964045_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.JH!MTB"
        threat_id = "2147964045"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_8_1 = {41 b9 32 71 00 00 41 b8 85 07 00 00 66 41 3b c9 74 7c 66 41 3b c8 74 76 b8 23 75 00 00 66 3b c8 74 6c ff c3 3b 9d a0 01 00 00 72 aa}  //weight: 8, accuracy: High
        $x_1_2 = "K32EnumProcesses" ascii //weight: 1
        $x_1_3 = "K32EnumProcessModulesEx" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_SXA_2147964318_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.SXA!MTB"
        threat_id = "2147964318"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 c0 4c 8d 05 ?? ?? ff ff 48 89 44 24 28 ?? ?? ?? 33 d2 89 44 24 20 33 c9 ff 15 ?? ?? ?? ?? 48 85 c0 74 ?? 48 8b c8 ff 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_SXB_2147965500_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.SXB!MTB"
        threat_id = "2147965500"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b6 44 13 ?? 48 8d 5b 01 34 aa 88 44 1d ?? 48 83 e9 01 75 eb}  //weight: 20, accuracy: Low
        $x_10_2 = {0f 57 c8 48 8d 4d ?? f3 0f 6f 05 ?? ?? ?? ?? 66 0f 6f d6 0f 57 d0 f3 0f 7f 55 ?? f3 0f 7f 4d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_SXC_2147967426_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.SXC!MTB"
        threat_id = "2147967426"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {41 b9 40 00 00 00 41 b8 00 30 00 00 8b d6 33 c9 41 ff d5 48 8b d8 48 85 c0}  //weight: 30, accuracy: High
        $x_5_2 = {f7 e9 c1 fa 0a 8b c2 c1 e8 1f 03 d0 69 c2 58 1b 00 00 2b c8 81 c1 b8 0b 00 00}  //weight: 5, accuracy: High
        $x_10_3 = "MyLoader" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AHA_2147972001_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AHA!MTB"
        threat_id = "2147972001"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "@  chromium: getEncryptedKey FAILED: " ascii //weight: 30
        $x_20_2 = "@[ERROR] Screenshot capture failed" ascii //weight: 20
        $x_10_3 = "@  chromium: masterKey.len=" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_KK_2147972590_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.KK!MTB"
        threat_id = "2147972590"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 0f b6 d0 41 80 e8 41 8d 42 20 0f b6 c8 41 80 f8 19 0f 47 ca 48 0f be c9 48 69 db 93 01 00 01 48 33 d9 45 0f b6 03 4d 8d 5b 01 45 84 c0}  //weight: 20, accuracy: High
        $x_10_2 = "C:\\Users\\Public\\venwin.lock" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_ISX_2147974846_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.ISX!MTB"
        threat_id = "2147974846"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {43 32 14 78 48 8d 4d d0 e8 ?? ?? ?? ?? 4c 8d 45 f0 48 83 7d 08 0f 4c 0f 47 45 f0 48 8d 4c 24 70 48 83 fb 0f 48 0f 47 ce 8d 47 01 99 41 f7 fd 48 63 c2 0f b6 14 08 43 32 54 78 01 48 8d 4d b0 e8 ?? ?? ?? ?? 83 c7 02 49}  //weight: 5, accuracy: Low
        $x_1_2 = "X-FORWARDED-HOST:" ascii //weight: 1
        $x_1_3 = "FILE_UPLOAD" ascii //weight: 1
        $x_1_4 = "FILE_DOWNLOAD" ascii //weight: 1
        $x_1_5 = "Clear Rules Success!" ascii //weight: 1
        $x_1_6 = "\\Temp\\iislog.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_LR_2147978898_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.LR!MTB"
        threat_id = "2147978898"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b c1 83 e0 0f 8a 04 02 30 04 39 48 ff c1 48 3b cb 72 ?? 48 85 ff 74 ?? 80 3f 7b 75 ?? 48 8d 15 9f 28 02 00 48 8b cf}  //weight: 20, accuracy: Low
        $x_10_2 = {41 8b c1 41 8d 49 10 83 e0 0f 41 8a 04 02 41 32 04 0f 42 88 04 0b 41 ff c1 44 3b cf}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_MK_2147980074_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.MK!MTB"
        threat_id = "2147980074"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "Drive.SetWindowsHookExW" wide //weight: 15
        $x_10_2 = "RasDialW.PostPipeMessage" wide //weight: 10
        $x_5_3 = "EndDoc.PostPipeMessage" wide //weight: 5
        $x_3_4 = "EntryPointProc.ReadData" wide //weight: 3
        $x_2_5 = "StartDllRec" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_MK_2147980074_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.MK!MTB"
        threat_id = "2147980074"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 8b 01 49 8b 49 08 42 0f b7 0c 41 66 42 33 0c 40 66 43 89 0c 42 49 ff c0 41 0f b7 41 10 4c 3b c0}  //weight: 20, accuracy: High
        $x_15_2 = {49 8b 01 49 8b 49 08 41 8a 0c 08 41 32 0c 00 43 88 0c 10 49 ff c0 41 0f b7 41 10 4c 3b c0}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_B_2147981305_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.B!MTB"
        threat_id = "2147981305"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4d 8d 09 4d 89 ff c7 45 d0 ?? ?? ?? ?? 8b 45 d0 4d 8d 6d 00 4d 8d 12 48 89 ff e9}  //weight: 30, accuracy: Low
        $x_20_2 = {0b 41 04 89 41 04 8b 45 ec 83 c8 00 89 45 ec 90 48 87 c9}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AV_2147981548_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AV!MTB"
        threat_id = "2147981548"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {45 8a 04 01 41 83 f0 ?? 44 88 84 01 ?? ?? ?? ?? 48 ff c0 48 3d ?? ?? ?? ?? 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_MKA_2147983212_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.MKA!MTB"
        threat_id = "2147983212"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 8b 49 08 49 8b 11 44 0f b6 04 08 44 32 04 10 46 88 04 10 48 ff c0 41 0f b7 49 10 48 3b c1}  //weight: 20, accuracy: High
        $x_15_2 = {49 8b 41 08 49 8b 09 42 0f b7 14 40 66 42 33 14 41 66 43 89 14 42 49 ff c0 41 0f b7 41 10 4c 3b c0}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_MKB_2147983213_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.MKB!MTB"
        threat_id = "2147983213"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 8b 01 49 8b 49 08 42 0f b7 0c 41 66 42 33 0c 40 66 42 89 0c 42 49 ff c0 41 0f b7 41 10 4c 3b c0}  //weight: 20, accuracy: High
        $x_15_2 = {49 8b 0b 49 8b 02 8a 0c 0a 32 0c 02 88 0c 32 48 ff c2 0f b7 0b 48 3b d1}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_MKC_2147983214_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.MKC!MTB"
        threat_id = "2147983214"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 8b 02 49 8b 09 41 0f b6 14 00 41 32 14 08 41 88 14 38 49 ff c0 41 0f b7 03 4c 3b c0}  //weight: 20, accuracy: High
        $x_15_2 = {0f b7 84 4a 9e 00 00 00 66 33 44 4a 0a 66 89 44 4d e0 48 ff c1 48 83 f9 4a}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AR_2147983564_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AR!MTB"
        threat_id = "2147983564"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "29"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {30 04 00 40 00 00 00 03 00 00 11 1f 1a 28}  //weight: 2, accuracy: High
        $x_6_2 = "/..%252f..%252f..%252fwindows/win.ini" ascii //weight: 6
        $x_4_3 = "/uploads/payload.exe" ascii //weight: 4
        $x_8_4 = "HIJACK: hosts OK" ascii //weight: 8
        $x_3_5 = "STEALTH: Explorer suspended" ascii //weight: 3
        $x_1_6 = "<UsbSpreadLoop>b__b" ascii //weight: 1
        $x_5_7 = "message_id\":\\d+.*?\"chat\":\\{\"id\":(-?\\d+)" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AY_2147984092_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AY!MTB"
        threat_id = "2147984092"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8b c1 c1 e8 18 30 42 ff 49 83 e8 01 75}  //weight: 10, accuracy: High
        $x_5_2 = {48 8d 14 30 41 0f b6 ca 32 0a 42 38 0c 02 75 ?? 48 ff c0 48 83 f8}  //weight: 5, accuracy: Low
        $x_1_3 = "out\\release\\app.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Ulise_AJ_2147984630_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Ulise.AJ!MTB"
        threat_id = "2147984630"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Ulise"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {0f b7 84 4a ?? ?? ?? ?? 66 33 44 4a ?? 66 89 44 4d c0 48 ff c1 48 83 f9}  //weight: 9, accuracy: Low
        $x_6_2 = {0f b7 04 4a 66 41 33 04 48 66 89 44 4c 40 48 ff c1 48 83 f9}  //weight: 6, accuracy: High
        $x_5_3 = {49 8b 02 49 8b 09 41 0f b6 14 00 41 32 14 08 41 88 14 38 49 ff c0 41 0f b7 03 4c 3b c0 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

