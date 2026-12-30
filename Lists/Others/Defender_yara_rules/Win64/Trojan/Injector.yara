rule Trojan_Win64_Injector_CD_2147731260_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.CD"
        threat_id = "2147731260"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {45 0f b6 ca 45 0f b6 c2 41 8d 41 fc 48 63 d0 0f b6 04 0a 41 30 04 08 45 8d 41 01 41 8d 41 fd 48 63 d0 0f b6 04 0a 41 30 04 08 41 8d 41 fe 48 63 d0 45 8d 41 02 0f b6 04 0a 41 30 04 08 41 8d 41 ff 48 63 d0 45 8d 41 03 0f b6 04 0a 41 30 04 08 41 80 c2 fc 75 aa}  //weight: 1, accuracy: High
        $x_1_2 = {0f b6 17 48 8b 5c 24 08 0f b6 c2 24 01 f6 d8 0f b6 41 1d 45 1a c0 d0 ea 41 80 e0 8d 44 32 c2 42 0f b6 14 18 0f b6 41 1e 41 32 d0 30 11 44 88 07 48 8b 7c 24 10 42 0f b6 04 18 30 41 01 0f b6 41 1f 42 0f b6 04 18 30 41 02 0f b6 41 1c 42 0f b6 04 18 30 41 03 c3}  //weight: 1, accuracy: High
        $x_1_3 = {48 89 5c 24 08 44 0f b6 02 48 8d 1d ?? ?? ?? ?? 0f b6 41 1d 4c 8d 59 04 4c 8b ca 41 b2 04 0f b6 04 18 41 32 c0 30 01 0f b6 41 1e 0f b6 04 18 30 41 01 0f b6 41 1f 0f b6 04 18 30 41 02 0f b6 41 1c 0f b6 04 18 30 41 03 41 0f b6 c0 c0 e8 07 45 02 c0 0f b6 c0 6b d0 1b 41 32 d0 41 88 11 66}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_GPKL_2147927074_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.GPKL!MTB"
        threat_id = "2147927074"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b c8 44 8b ca 0f 1f 40 00 6b c9 21 4d 8d 40 01 41 33 c9 45 0f be 48 ff 45 85 c9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_LM_2147946819_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.LM!MTB"
        threat_id = "2147946819"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 0f b6 09 41 ff c0 83 e1 0f 4a 0f be 84 31 60 ad 76 00 42 8a ?? ?? ?? ?? ?? ?? 4c 2b c8 41 8b 51 fc d3 ea ff ca 45 3b c3}  //weight: 10, accuracy: Low
        $x_15_2 = {4a 0f be 84 19 60 ad 76 00 42 8a ?? ?? ?? ?? ?? ?? 48 2b d0 8b 42 fc 4c 8d 42 04 d3 e8 49 89 51 08 41 89 41 20 8b 02 4d 89 41 08 41 89 41 24 49 83 ea 01}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_KK_2147948308_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.KK!MTB"
        threat_id = "2147948308"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a 94 04 8e 00 00 00 89 d7 40 f6 df 19 c9 83 e1 44 31 ca 41 88 14 02 48 ff c0 48 83 f8 12}  //weight: 20, accuracy: High
        $x_10_2 = {0f b7 c0 49 ff c3 31 d0 c1 ea 10 69 c0 3b 9f 5d 04 31 c2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_KK_2147948308_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.KK!MTB"
        threat_id = "2147948308"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 33 c1 48 8b d0 8b c0 48 c1 ea ?? 48 33 d0 41 83 e0 ?? 48 8b c2 49 33 c1 41 be ?? 00 00 00 48 35 ?? ?? ?? ?? 41 8b ce 48 c1 e8 08 41 2a c8 48 33 c2}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_KK_2147948308_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.KK!MTB"
        threat_id = "2147948308"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {42 0f b6 4c 3d 4f 00 c1 80 f1 17 42 88 4c 3d 4f 42 80 74 3d 50 17 fe c0 49 83 c7 02 49 83 ff 1f}  //weight: 20, accuracy: High
        $x_10_2 = {48 89 c8 49 f7 e0 48 c1 ea 04 48 6b c2 e2 48 01 e8 48 83 c0 50 0f b6 14 01 30 ca 41 30 54 0d 00 8d 51 01 32 54 01 01 41 30 54 0d 01 48 83 c1 02 4c 39 c9}  //weight: 10, accuracy: High
        $x_5_3 = "[+] The injection has succeeded" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_KK_2147948308_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.KK!MTB"
        threat_id = "2147948308"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "Bot Automated Stealer V20" ascii //weight: 4
        $x_3_2 = "C:\\Users\\Public\\done.tmp" ascii //weight: 3
        $x_2_3 = "Payload.dll" ascii //weight: 2
        $x_1_4 = "\" --headless=new --disable-gpu --remote-debugging-port=0" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_KK_2147948308_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.KK!MTB"
        threat_id = "2147948308"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 45 fc 48 63 c0 48 8b 4d 10 48 01 c1 8b 45 fc 48 89 4d f0 b9 ff 00 00 00 99 f7 f9 0f be d2 48 8b 45 f0 0f be 00 31 d0 48 8b 4d f0 88 01}  //weight: 20, accuracy: High
        $x_10_2 = "dC:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe" wide //weight: 10
        $x_5_3 = "ENCPENCPTOK" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_NM_2147951188_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.NM!MTB"
        threat_id = "2147951188"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8d 0d 42 e5 09 00 bf 01 00 00 00 ?? b8 e0 f9 ff 48 85 db 76 5c 48 89 44 ?? 28 48 c7 44 ?? 20 00 00 00 00 48 8b 54 ?? 28 48 89 54 ?? 20 48 8b 05 ac 83 1a 00 48 8d 5c ?? 20 b9 01 00 00 00 48 89 cf ?? e2 76 fb ff 66}  //weight: 2, accuracy: Low
        $x_1_2 = {48 8d 05 62 f4 08 00 66 ?? ?? 3b 08 f6 ff 48 8b 8c ?? a8 00 00 00 48 89 48 08 48 8b 8c ?? b0 00 00 00 48 89 48 10}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AHJ_2147951991_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AHJ!MTB"
        threat_id = "2147951991"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 63 8d c4 fe ff ff 48 8b d1 48 c1 e2 08 48 03 d1 0f b7 8d c4 fe ff ff 48 33 ca 48 33 c8}  //weight: 10, accuracy: High
        $x_30_2 = {48 03 d0 48 63 85 1c ff ff ff 48 03 d0 48 63 85 18 ff ff ff 48 03 d0 48 03 95 10 ff ff ff 48 33 95 28 ff ff ff 48 87 11 48}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_PGIN_2147954056_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.PGIN!MTB"
        threat_id = "2147954056"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {50 61 79 6c 6f 61 64 20 63 6f 70 69 65 64 20 74 6f 20 6c 6f 63 61 6c 20 6d 61 70 70 69 6e 67 3a 20 30 78 25 70 0a}  //weight: 2, accuracy: High
        $x_2_2 = {53 65 63 74 69 6f 6e 20 6d 61 70 70 65 64 20 69 6e 74 6f 20 72 65 6d 6f 74 65 20 70 72 6f 63 65 73 73 20 61 74 3a 20 30 78 25 70 0a}  //weight: 2, accuracy: High
        $x_1_3 = "Injection completed successfully!" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXA_2147956727_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXA!MTB"
        threat_id = "2147956727"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {ff c0 48 98 48 c7 44 24 ?? ?? ?? ?? ?? 4c 8b c8 4c 8d 45 50 48 8b 95 d8 01 00 00 48 8b 8d b8 01 00 00 ff 15}  //weight: 15, accuracy: Low
        $x_10_2 = {48 6b c0 01 48 8b 8d 18 04 00 00 48 8b 04 01 48 89 45 08 b8 ?? ?? ?? ?? 48 6b c0 ?? 48 8b 8d 18 04 00 00 48 8b 04 01}  //weight: 10, accuracy: Low
        $x_1_3 = "DLL Inject" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXB_2147957469_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXB!MTB"
        threat_id = "2147957469"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8b 44 24 38 0f b7 40 14 48 8b 4c 24 38 48 8d 44 01 18 48 63 4c 24 30 48 6b c9 ?? 48 03 c1 48 89 44 24 48}  //weight: 10, accuracy: Low
        $x_1_2 = "Injected sucessfully" ascii //weight: 1
        $x_1_3 = "AgentService.exe" ascii //weight: 1
        $x_1_4 = "Hook detect" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_LMB_2147957708_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.LMB!MTB"
        threat_id = "2147957708"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 63 44 24 24 33 d2 b9 10 00 00 00 48 f7 f1 48 8b c2 0f be 44 04 7c 48 63 4c 24 24 48 8b 54 24 58 0f b6 0c 0a 33 c8 8b c1 48 63 4c 24 24 48 8b 54 24 58 88 04 0a}  //weight: 20, accuracy: High
        $x_10_2 = {48 8b 4c 24 40 48 03 c8 48 8b c1 48 89 44 24 58 c7 44 24 24 00 00 00 00 eb ?? 8b 44 24 24 ff c0 89 44 24 24 48 8b 44 24 30 8b 40 10 39 44 24 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXC_2147958668_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXC!MTB"
        threat_id = "2147958668"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {48 89 44 24 68 c5 fe 6f 44 24 50 c5 fd ef 4c 24 30 c5 fe 7f 4c 24 30 c5 f8 77}  //weight: 15, accuracy: High
        $x_10_2 = {48 8b 44 24 20 48 89 44 24 48 48 89 4c 24 20 48 8d 4c 24 30 48 8b 44 24 20 48 89 54 24 20 33 d2 48 89 44 24 50 48 8b 44 24 20 4c 89 44 24 20 48 89 44 24 58}  //weight: 10, accuracy: High
        $x_1_3 = "chrome" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXD_2147959940_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXD!MTB"
        threat_id = "2147959940"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {44 32 d6 41 fe c2 c1 64 24 08 ?? 41 80 f2 86 48 c7 44 24 00 ?? ?? ?? ?? 41 d0 ca 48 c1 74 24 08 ?? 66 81 6c 24 01 ?? ?? 48 c1 4c 24 07 ?? 41 80 f2 32 48 ff 44 24 08 c1 7c 24 0b}  //weight: 20, accuracy: Low
        $x_10_2 = {41 fe cb 41 32 f3 f7 5c 24 ?? 48 c1 4c 24 ?? ?? 4e 8d 5c 1c ?? 41 88 0b 0f 99 44 24 ?? 48 8d 64 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AMTB_2147960766_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector!AMTB"
        threat_id = "2147960766"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "RtlAdjustPrivilege" ascii //weight: 1
        $x_1_2 = "NtRaiseHardError" ascii //weight: 1
        $x_1_3 = "lsass.exe" ascii //weight: 1
        $x_1_4 = "NtQueryVirtualMemory" ascii //weight: 1
        $x_1_5 = "NtQuerySystemInformation" ascii //weight: 1
        $x_1_6 = "QWNjZWxNb2RlID0gMApTZW5zaXRpdml0eSA9IDEuMwpBY2NlbGVyYXRpb24gPSAw" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXE_2147961408_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXE!MTB"
        threat_id = "2147961408"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 8b d4 49 8b cf ff 15 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? 48 39 7d e8 0f 85 ?? ?? ?? ?? 4c 89 6c 24 30 44 89 6c 24 28 4c 89 64 24 20 4c 8b 0d ?? ?? ?? ?? 45 33 c0 33 d2 49 8b cf ff 15 ?? ?? ?? ?? 48 8b d8 48 85 c0}  //weight: 30, accuracy: Low
        $x_10_2 = "Successfully injected" ascii //weight: 10
        $x_10_3 = "bypass anti-cheat hook" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AHM_2147961742_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AHM!MTB"
        threat_id = "2147961742"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 63 d0 48 8b 45 20 48 01 d0 44 89 c2 31 ca 88 10 83 45 fc ?? 8b 45 fc 48 98 48 3b 45 28 72}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 45 c7 c1 e0 ?? 89 c2 0f b6 45 c6 09 d0 89 c2 48 8b 45 10 89 10 e9}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_PGAD_2147963583_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.PGAD!MTB"
        threat_id = "2147963583"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "\\injector.dll" ascii //weight: 1
        $x_1_2 = "//10.148.0.8:8000/injector.bin" ascii //weight: 1
        $x_1_3 = "win_update_service.exe" ascii //weight: 1
        $x_1_4 = "cmd.exe /c curl -s -L \"" ascii //weight: 1
        $x_1_5 = {44 4c 4c 20 49 4e 4a 45 43 54 49 4f 4e 20 53 55 43 43 45 53 53 46 [0-3] 4c 4c 59 21}  //weight: 1, accuracy: Low
        $x_1_6 = "log.txt" ascii //weight: 1
        $x_1_7 = "notepad.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_PGAD_2147963583_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.PGAD!MTB"
        threat_id = "2147963583"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "C:\\\\Boot\\memtest.exe" ascii //weight: 1
        $x_1_2 = "Full Delphi Virus/Worm made By FuTuRaX" ascii //weight: 1
        $x_1_3 = "C:\\\\Bat00100.bat" ascii //weight: 1
        $x_1_4 = "FACEHACKER" ascii //weight: 1
        $x_1_5 = "software\\microsoft\\windows\\currentversion\\run" ascii //weight: 1
        $x_1_6 = "C:\\\\WINDOWS\\ServicePackFiles\\i386\\lang\\tintsetp.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXF_2147964948_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXF!MTB"
        threat_id = "2147964948"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 83 c2 70 45 33 ed 4c 89 6c 24 20 41 b9 08 00 00 00 4c 8d 85 b8 00 00 00 48 8b 0d ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 c1 eb 20 48 89 9d}  //weight: 20, accuracy: Low
        $x_5_2 = "Injected" ascii //weight: 5
        $x_1_3 = "RobloxPlayerBeta.exe" ascii //weight: 1
        $x_1_4 = "Waiting for hook" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXG_2147965214_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXG!MTB"
        threat_id = "2147965214"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {45 0f b7 02 8d 48 ?? 66 83 f9 19 8d 50 ?? 66 0f 47 d0 41 8d 40 ?? 66 83 f8 19 41 8d 48 ?? 66 41 0f 47 c8 66 3b d1 ?? ?? 41 0f b7 41 ?? 49 83 c1 02 49 83 c2 02 66 85 c0}  //weight: 30, accuracy: Low
        $x_10_2 = {46 0f b6 44 0c 40 49 8b c9 48 8b c6 49 f7 e1 48 c1 ea 03 48 6b c2 0f 48 2b c8 0f b6 0c 29 48 03 cb 49 03 c8 0f b6 d9 0f b6 44 1c 40 42 88 44 0c 40 49 ff c1 44 88 44 1c 40 49 81 f9 00 01 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXH_2147965730_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXH!MTB"
        threat_id = "2147965730"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {c7 44 24 20 40 00 00 00 44 8b 46 50 48 8b 56 30 ff 15 ?? ?? ?? ?? 4c 8b f8 48 85 c0 75 07 33 ff ?? ?? ?? ?? ?? 44 8b 4e 54 45 33 ed 48 8b 4c 24 50 4c 8b c3 49 8b d7 4c 89 6c 24 20 ff 15 ?? ?? ?? ?? 85 c0}  //weight: 10, accuracy: Low
        $x_5_2 = "Target process is 32-bit: %s" ascii //weight: 5
        $x_20_3 = "C:\\Users\\%s\\AppData\\Local\\Temp\\scoped_dir" ascii //weight: 20
        $x_5_4 = "Source32: %s, Target32: %s" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXI_2147967066_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXI!MTB"
        threat_id = "2147967066"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Attempt to inject into browser process" ascii //weight: 30
        $x_20_2 = "InfectorDLL" ascii //weight: 20
        $x_10_3 = "This would require native messaging or other injection methods" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXJ_2147967263_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXJ!MTB"
        threat_id = "2147967263"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {c7 44 24 40 71 77 65 61 c7 44 24 44 73 64 33 32 c7 44 24 48 31 7a 78 63 c6 44 24 4c 00 48 c7 45 b8 0f 00 00 00}  //weight: 30, accuracy: High
        $x_20_2 = {c7 44 24 60 57 72 69 74 c7 44 24 64 65 50 72 6f c7 44 24 68 63 65 73 73 c7 44 24 6c 4d 65 6d 6f 66 c7 44 24 70 72 79}  //weight: 20, accuracy: High
        $x_10_3 = {0f b6 0c 13 88 0a 48 ff c2 48 8d 0c 17 8b 85 60 01 00 00 48 3b c8 72 e8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_ARR_2147967501_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.ARR!MTB"
        threat_id = "2147967501"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 44 24 ?? f3 0f 6f 0c 33 f3 0f 6f 44 1c ?? 0f 55 ce 0f 57 c8 f3 0f 7f 0c 33 48 83 c3}  //weight: 10, accuracy: Low
        $x_4_2 = {44 8b c0 4c 89 44 24 ?? 41 8b 44 24 ?? 41 8b ce 48 03 c2 41 83 c6 ?? 0f b7 14 01 0f b7 ca 66 3b d7}  //weight: 4, accuracy: Low
        $x_6_3 = {41 8b 44 24 ?? 48 03 c2 45 8b ce 4c 03 c8 41 83 c6 ?? 4c 89 4d 88 41 8b 41 04 48 83 e8 ?? 48 d1 e8 85 c0}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_MK_2147967634_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.MK!MTB"
        threat_id = "2147967634"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {42 8d 0c 28 48 8d 55 84 66 31 0c 42 48 8d 14 42 8b 4d 80 ff c0 3b c1}  //weight: 20, accuracy: High
        $x_15_2 = {8b c2 48 8d 4d e4 48 03 c8 8d 42 83 ff c2 30 01 8b 5d e0 3b d3}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_MK_2147967634_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.MK!MTB"
        threat_id = "2147967634"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 8a c1 41 8d 49 c5 02 c0 02 c8 42 32 4c 0a 01 42 88 0c 0a 49 ff c1 4d 3b c8}  //weight: 20, accuracy: High
        $x_15_2 = {41 0f b7 c1 6b c8 07 b8 ff 3a 00 00 66 2b c8 66 42 33 4c 4a 02 66 42 89 0c 4a 49 ff c1 4d 3b c8}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_MK_2147967634_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.MK!MTB"
        threat_id = "2147967634"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {44 8b 43 14 41 8b c8 41 8b c0 48 c1 e8 1e 83 e0 01 48 c1 e9 1d 83 e1 01 48 8d 0c 48 41 8b c0 48 c1 e8 1f 48 8d 0c 48 41 8b c0 44 8b 54 8d 00 41 0f ba ea 09 25 ?? ?? ?? ?? 8b 03 44 0f 44 54 8d 00 8b c8}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_MK_2147967634_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.MK!MTB"
        threat_id = "2147967634"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 31 ca 48 89 90 10 00 00 00 48 b9 c7 c6 a3 5b b6 3a 9e ff 48 ba 0f af d0 79 e4 27 9d ca 48 33 d1 48 89 90 18 00 00 00}  //weight: 20, accuracy: High
        $x_15_2 = {45 8b 14 13 44 33 d0 44 8b ?? ?? ?? ?? ?? 65 4c 8b 04 ?? ?? 00 00 00 4f 8b 0c c8 47 89 94 19 28 00 00 00 05 ?? ?? ?? ?? ff c1 49 83 c3 04 83 f9 03}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXK_2147967725_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXK!MTB"
        threat_id = "2147967725"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 8b 44 24 28 31 c9 48 2b 4c 24 08 48 01 c8 48 8b 4c 24 18 0f b6 04 08 48 8b 4c 24 30 48 8b 54 24 18 0f b6 0c 11}  //weight: 30, accuracy: High
        $x_20_2 = {48 01 c8 8b 48 08 48 8b 44 24 50 89 08 48 8b 44 24 48 48 8b 4c 24 30 48 63 54 24 2c 48 6b d2 28 48 01 d1}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXL_2147967930_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXL!MTB"
        threat_id = "2147967930"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "56"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Succsesfully injected" ascii //weight: 30
        $x_15_2 = "[-] DLL not placed. Exiting loader..." ascii //weight: 15
        $x_5_3 = "sideloadingdll" ascii //weight: 5
        $x_5_4 = "eac injector" ascii //weight: 5
        $x_1_5 = "CLSID\\{4B770032-31CA-43B1-AB0D-32C5FE2F82FA}" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXM_2147968904_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXM!MTB"
        threat_id = "2147968904"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "80"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Injecting payload..." ascii //weight: 30
        $x_20_2 = "[+] Payload is already valid PE (no decryption needed)" ascii //weight: 20
        $x_20_3 = "[+] Payload loaded from file (" ascii //weight: 20
        $x_5_4 = "Killing browser processes..." ascii //weight: 5
        $x_5_5 = "Creating suspended process:" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_NWB_2147969007_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.NWB!MTB"
        threat_id = "2147969007"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "iCAenGTOewfL.ayojID string; iCAenGTOewfL.lyPFow *GniY6Jk7iWK.EaYNdnv }]).Load" ascii //weight: 2
        $x_2_2 = "uPN1x7WGKig2.UisnTohHcxkR" ascii //weight: 2
        $x_1_3 = "fPuXS8l.(*G4NOnB17r).XORKeyStream" ascii //weight: 1
        $x_1_4 = "vcrl22QTuLuI.(*XWlAYV).MarshalBinary" ascii //weight: 1
        $x_1_5 = "ayCsaW.(*A91BhiJRI).NewProc" ascii //weight: 1
        $x_1_6 = "fPuXS8l.(*IOUwnBgVj82F).CryptBlocks" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXO_2147969523_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXO!MTB"
        threat_id = "2147969523"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "120"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4c 8b f1 4c 2b f2 4c 8b 45 d8 49 8b c0 48 2b c2 4c 3b f0 77 2c 48 89 4d d0 48 8d 7d c0 49 83 f8 0f 48 0f 47 7d c0 48 03 fa 4d 8b c6 33 d2 48 8b cf e8 ?? ?? ?? ?? 42 c6 04 37 00}  //weight: 10, accuracy: Low
        $x_50_2 = "_signer.bat" ascii //weight: 50
        $x_30_3 = "-CertStoreLocation Cert:\\CurrentUser\\My -NotAfter (Get-Date).AddYears(1)" ascii //weight: 30
        $x_20_4 = "$certPath = $env:TEMP + '\\temp_cert.cer'" ascii //weight: 20
        $x_10_5 = "VALORANT-Win64-Shipping.exe" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AH_2147969950_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AH!MTB"
        threat_id = "2147969950"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[+] Shellcode injected into self" ascii //weight: 30
        $x_20_2 = "[-] Shellcode injection failed" ascii //weight: 20
        $x_10_3 = "[-] API missing" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_MX_2147970168_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.MX!MTB"
        threat_id = "2147970168"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {45 8b c7 33 d2 b9 ff ff 1f 00 ff 15 06 de 01 00 48 8b f8 48 85 c0 0f 84 dd 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = {48 8b 45 c0 48 63 48 04 4c 89 6c 0d c0 48 8b 45 c0 48 63 48 04 8d 91 58 ff ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AHD_2147970871_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AHD!MTB"
        threat_id = "2147970871"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f be c9 83 f1 ?? 8b 44 24 40 03 c8 89 4c 24 40 48 8d 52 ?? 0f b6 02 0f b6 c8 84 c0 75}  //weight: 30, accuracy: Low
        $x_20_2 = {41 33 c8 33 cb 8b c2 49 03 c3 89 8c 85 60 05 00 00 ff c2 45 03 c2 83 fa ?? 7c}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_MCW_2147971600_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.MCW!MTB"
        threat_id = "2147971600"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {cf c0 27 f6 7c 90 fe fe 8b 9c 87 93 8b 9f d0 9c 8d 96 fe fe 4f e5 fe fe c8 cc d0 ca c7 fe fe fe 30 71 73 36 70 33 00 00 00 00 48 81 ec 80 00 00 00 e8 19 49 00 00 48 8b d8 e8 51 4a 00 00 48}  //weight: 1, accuracy: High
        $x_1_2 = {9f 33 a8 d1 7c 90 fe fe 9d 9b 8e 95 90 8e d0 9c 8d 96 fe fe 4f e5 fe fe cc ce cb d0 c7 c9 fe fe 30 71 73 36 70 33 00 00 00 00 48 81 ec 80 00 00 00 e8 19 49 00 00 48 8b d8 e8 51 4a 00 00 48}  //weight: 1, accuracy: High
        $x_1_3 = {b0 76 10 d1 7c 90 fe fe 8b 87 89 95 84 9b d0 9c 8d 96 fe fe 4f e5 fe fe cf cd c8 d0 c9 c6 fe fe 30 71 73 36 70 33 00 00 00 00 48 81 ec 80 00 00 00 e8 19 49 00 00 48 8b d8 e8 51 4a 00 00 48}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Injector_LR_2147972219_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.LR!MTB"
        threat_id = "2147972219"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {40 88 7c 04 78 48 83 c7 01 48 83 ff 40 75 ?? 4b 8d 04 3f 48 8d 14 40 48 c1 ea 03 48 ff c2 48 c7 44 24 20 01 00 00 00 48 8d 74 24 60 45 31 c0 41 b9 01 00 00 00 48 89 f1}  //weight: 20, accuracy: Low
        $x_10_2 = {41 0f b6 4e ff 8b d5 c1 e2 06 0f b6 6c 0c 78 8d 4f 06 0b ea 83 ff 01 76 ?? 83 c7 fe 89 ea 89 f9 d3 ea 4c 3b 64 24 48}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_LR_2147972219_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.LR!MTB"
        threat_id = "2147972219"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "master key give me, length =" ascii //weight: 1
        $x_2_2 = "Opera master key not give me" ascii //weight: 2
        $x_3_3 = "master key not give me" ascii //weight: 3
        $x_4_4 = "Scanning Desktop for TXT files (depth 6)" ascii //weight: 4
        $x_5_5 = "Elevator DLL loaded from server" ascii //weight: 5
        $x_6_6 = "OCR DLL loaded from server" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_LR_2147972219_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.LR!MTB"
        threat_id = "2147972219"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "] Try running injector as Administrator." ascii //weight: 1
        $x_2_2 = "[+] DLL confirmed loaded at base 0x%p" ascii //weight: 2
        $x_3_3 = "[+] Injection successful" ascii //weight: 3
        $x_4_4 = "=== Simple DLL Injector ===" ascii //weight: 4
        $x_5_5 = "Usage: injector.exe <process_name> <dll_path>" ascii //weight: 5
        $x_6_6 = "[*] Found '%s' (PID: %lu)" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_LR_2147972219_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.LR!MTB"
        threat_id = "2147972219"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+] DLL injected successfully! Remote HMODULE=0x%p" ascii //weight: 1
        $x_2_2 = "[+] DLL: %s injected into PID %lu" ascii //weight: 2
        $x_3_3 = "  CRACKED BY MAGIC INJECTOR v1" ascii //weight: 3
        $x_4_4 = "[+]   2. Spoof success responses if auth fails" ascii //weight: 4
        $x_5_5 = "[+]   3. Patch auth conditional jumps in .text" ascii //weight: 5
        $x_6_6 = "[+]   4. Log all crypto operations (check the log)" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_LR_2147972219_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.LR!MTB"
        threat_id = "2147972219"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+]   INJECTION SUCCESSFUL!" ascii //weight: 1
        $x_2_2 = "[+] DLL loaded into svchost.exe (PID: %d)" ascii //weight: 2
        $x_3_3 = "[+] Check Process Hacker for verification" ascii //weight: 3
        $x_4_4 = "[+] Randomly selected PID: %d" ascii //weight: 4
        $x_5_5 = "[*] Starting injection..." ascii //weight: 5
        $x_6_6 = "[DEBUG] Starting hybrid injection (Manual Map + Driver Thread)..." ascii //weight: 6
        $x_7_7 = "[DEBUG] Preparing shellcode and data for pure driver-based injection..." ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_LR_2147972219_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.LR!MTB"
        threat_id = "2147972219"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+] Injection completed successfully" ascii //weight: 1
        $x_2_2 = "No injectable SYSTEM process with matching architecture found" ascii //weight: 2
        $x_3_3 = "for arch check. Assuming same arch as injector." ascii //weight: 3
        $x_4_4 = "Use correct injector version." ascii //weight: 4
        $x_5_5 = "[+] Injection successful" ascii //weight: 5
        $x_6_6 = "Write payload failed. Status: 0x" ascii //weight: 6
        $x_7_7 = "[+] Non-elevated -> Targeting explorer.exe" ascii //weight: 7
        $x_8_8 = "[+] Elevated -> Using SYSTEM process" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_SXP_2147972663_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXP!MTB"
        threat_id = "2147972663"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[success] Injected via BlackBone at %p" ascii //weight: 30
        $x_20_2 = "[success] Injected" ascii //weight: 20
        $x_5_3 = "[info] Read token from file '%s': len=%zu" ascii //weight: 5
        $x_5_4 = "[info] Attached to %s (PID: %lu)" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_MKA_2147972731_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.MKA!MTB"
        threat_id = "2147972731"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {45 30 54 18 0a 41 89 c2 48 ff c3 48 83 fb ?? ?? ?? 41 c6 40 09 01 49 83 c0 0a 31 c9 ba 01}  //weight: 20, accuracy: Low
        $x_15_2 = {41 0f b6 6c 18 0a 40 30 cd 41 88 6c 18 0a 41 ff c2 45 89 10 44 39 d1}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_MKA_2147972731_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.MKA!MTB"
        threat_id = "2147972731"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 0f b6 07 41 0f b6 4f 01 c1 e0 10 c1 e1 08 09 c8 41 0f b6 4f 02 09 c8 49 83 fd 04}  //weight: 20, accuracy: High
        $x_15_2 = {43 0f b6 44 17 fe 47 0f b6 44 17 ff c1 e0 10 41 c1 e0 08 44 09 c0 47 0f b6 04 17 49 83 c2 03 44 09 c0 4c 8d 41 04 4d 39 e8}  //weight: 15, accuracy: High
        $x_5_3 = "{\"agent_id\":\"%s\",\"filename\":\"screenshot.bmp\",\"content_b64\":\"%s\"}" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_15_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Injector_SXQ_2147973769_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.SXQ!MTB"
        threat_id = "2147973769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {44 8a 02 4c 8d 1d ?? ?? ?? ?? 49 8b c1 4c 03 ce 83 e0 0f 42 8a 04 18 41 32 c0 88 02 48 03 d6 4c 2b d6 75 dc}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 c3 03 de 6b c8 5d 80 e9 5d 88 0f 48 03 fe 41 3b de 72 eb}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_MKB_2147974577_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.MKB!MTB"
        threat_id = "2147974577"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 8b 42 24 44 8d 0c 09 4a 8d 0c 00 44 8b 42 1c 42 0f b7 0c 09 c1 e1 02 48 63 c9 48 8d 14 08 42 8b 14 02 48 01 d0}  //weight: 20, accuracy: High
        $x_15_2 = {44 6b c1 04 45 89 c0 49 01 c0 45 8b 0c 30 41 b8 6f 24 00 00 49 01 c1}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Injector_A_2147977412_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.A!MTB"
        threat_id = "2147977412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 ba 65 53 28 9f 0b 19 ed b2 48 03 d7 4c 8b d2 49 3b c2 41 b8 ?? 00 00 00 41 ba ?? 00 00 00 45 0f 44 c2}  //weight: 30, accuracy: Low
        $x_20_2 = {b9 26 d5 8c fe 80 f1 ?? 41 89 d1 41 d3 e1 41 8b 0c 83 c1 e1}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_A_2147977412_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.A!MTB"
        threat_id = "2147977412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4f 8b 1c d8 4d 8b 04 09 49 31 c0 4f 89 84 0b ?? 00 00 00 ff c2 49 03 c2 49 83 c1 ?? 83 fa ?? 72}  //weight: 30, accuracy: Low
        $x_20_2 = {4f 8b 0c cb 66 44 8b d8 66 45 33 1c 0a 66 47 89 9c 11 ?? 00 00 00 ff c2 49 83 ea}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_A_2147977412_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.A!MTB"
        threat_id = "2147977412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4c 89 b5 a8 00 00 00 48 8b 05 ?? ?? ?? ?? 48 8d 8d a8 00 00 00 48 89 4c 24 20 4c 8b cf 4c 8b c3 48 8b 8d 80 00 00 00 ff d0 85 c0 75 49 48 39 bd a8 00 00 00 75 40 48 8b 05 ?? ?? ?? ?? 44 89 74 24 20}  //weight: 10, accuracy: Low
        $x_5_2 = {48 89 44 24 58 48 8d 1c 38 48 89 5c 24 68 4c 8b c7 33 d2 48 8b c8 e8 ?? ?? ?? ?? 48 89 5c 24 60 4c 8b c7 48 8b 54 24 58 48 8d 4c 24 70 ff 15 ?? ?? ?? ?? 48 8b 54 24 68 4c 89 74 24 68 48 8b 4c 24 60}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_A_2147977412_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.A!MTB"
        threat_id = "2147977412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "150"
        strings_accuracy = "High"
    strings:
        $x_50_1 = "[inject] desired base failed, retrying anywhere" ascii //weight: 50
        $x_40_2 = "[inject] entry=0x[inject] remoteBase=0x" ascii //weight: 40
        $x_30_3 = "[spawn] inject failed, killing child" ascii //weight: 30
        $x_20_4 = "[boot] sandboxed, exiting" ascii //weight: 20
        $x_10_5 = "C:\\Windows\\Temp\\loader.log" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_B_2147978326_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.B!MTB"
        threat_id = "2147978326"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 89 8c 24 88 00 00 00 48 83 f9 ?? 73 ?? 42 80 34 21 ?? 42 0f b6 04 21 c0 c8 ?? 42 88 04 21 34 ?? 42 88 04 21 48 ff c1 eb}  //weight: 30, accuracy: Low
        $x_20_2 = {45 0f b6 c8 4c 33 ce 4c 0f af cf 0f b6 c0 4c 33 c8 4c 0f af cf 0f b6 c1 4c 33 c8}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_B_2147978326_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.B!MTB"
        threat_id = "2147978326"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 44 24 20 48 8b ce 41 b9 40 00 00 00 41 b8 06 00 00 00 ff 15 ?? ?? ?? ?? 85 c0 74 67 48 8d 44 24 38 41 b9 06 00 00 00 4c 8b c3 48 89 44 24 20 48 8b d7 48 8b ce ff 15}  //weight: 10, accuracy: Low
        $x_10_2 = {48 8d 4d e0 e8 ?? ?? ?? ?? 48 8d 55 80 48 83 fb 0f 48 0f 47 55 80 41 b8 01 00 00 00 48 8d 4d e0 e8}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_C_2147979402_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.C!MTB"
        threat_id = "2147979402"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+] INJECTION BASARILI" ascii //weight: 1
        $x_1_2 = "[-] Shellcode icin bellek tahsis edilemedi. Hata:" ascii //weight: 1
        $x_1_3 = "[-] Shellcode yazilamadi. Hata:" ascii //weight: 1
        $x_1_4 = "[-] Remote thread olusturulamadi. Hata:" ascii //weight: 1
        $x_1_5 = "Injector" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AB_2147979621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AB!MTB"
        threat_id = "2147979621"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 8b 55 18 48 8b 45 f8 48 01 d0 0f b6 08 48 8b 45 f8 ba ?? ?? ?? ?? 48 f7 75 30 48 8b 45 28 48 01 d0 0f b6 10 4c 8b 45 10 48 8b 45 f8 4c 01 c0 31 ca 88 10}  //weight: 15, accuracy: Low
        $x_3_2 = "[+]Send Success !  %d Byte" ascii //weight: 3
        $x_2_3 = "Write thread launched" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AMX_2147981534_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AMX!MTB"
        threat_id = "2147981534"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Injecting into notepad.exe (PID:" ascii //weight: 10
        $x_5_2 = "Injection successful" ascii //weight: 5
        $x_5_3 = "Injection failed" ascii //weight: 5
        $x_5_4 = "SeDebugPrivilege" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AS_2147981806_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AS!MTB"
        threat_id = "2147981806"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "atheryx inject" ascii //weight: 10
        $x_2_2 = "injector.exe inject <pid|name>      inject and open shell" ascii //weight: 2
        $x_5_3 = "injector.exe list                   windows + processes" ascii //weight: 5
        $x_6_4 = "[-] cannot reach payload pipe (pid " ascii //weight: 6
        $x_4_5 = "[*] shell ready. type 'help'. 'exit' closes." ascii //weight: 4
        $x_3_6 = "[+] injected -> base 0x" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_YBB_2147982039_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.YBB!MTB"
        threat_id = "2147982039"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 8b cb 49 01 c8 81 c1 ?? ?? ?? ?? 4c 89 c0 48 d3 e8 49 33 c0 48 0f af c6 48 8b c8 48 c1 e9 ?? 48 33 c8 48 0f af cf 48 89 c8 48 c1 e8}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_D_2147982098_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.D!MTB"
        threat_id = "2147982098"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 84 24 c4 00 00 00 60 2e 20 be c7 84 24 c0 00 00 00 00 00 00 00 66 c7 84 24 8e 00 00 00 48 6e 48 b8 8a 62 7b 81 49 f9 78 3c}  //weight: 20, accuracy: High
        $x_10_2 = {43 0f b6 2c 18 41 89 de 41 83 e6 07 44 0f a3 f5 40 0f 92 c5 ff c3 89 5a 10 83 fb 08 75 10}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AR_2147982461_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AR!MTB"
        threat_id = "2147982461"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {4f 8b 0c c8 41 89 c0 66 45 03 04 12 66 47 89 84 11 ?? ?? ?? ?? ff c1 49 83 c2}  //weight: 15, accuracy: Low
        $x_5_2 = {44 0f b6 14 11 41 30 c2 44 8b 0d ?? ?? ?? ?? 65 4c 8b 04 25 ?? ?? ?? ?? 4f 8b 0c c8 45 88 94 09 ?? ?? ?? ?? 04 ?? 48 ff c1 83 f9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AR_2147982461_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AR!MTB"
        threat_id = "2147982461"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {ff c8 83 c8 ?? ff c0 48 98 42 0f b6 84 00 ?? ?? ?? ?? 42 32 84 01 ?? ?? ?? ?? 88 44 0d 30 48 8d 41}  //weight: 10, accuracy: Low
        $x_6_2 = "[IO.File]::WriteAllBytes(  (Join-Path $env:temp 'out.exe'),  [Convert]::FromBase64String($p));" ascii //weight: 6
        $x_4_3 = "Start-Process (Join-Path $env:temp 'out.exe')" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AA_2147982500_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AA!MTB"
        threat_id = "2147982500"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_16_1 = {66 44 8b d0 66 45 33 14 10 44 8b 1d ?? ?? ?? ?? 65 4c 8b 0c 25 ?? ?? ?? ?? 4f 8b 1c d9 66 47 89 94 03}  //weight: 16, accuracy: Low
        $x_4_2 = {4f 8b 04 c2 44 0f b6 14 11 41 30 c2 45 88 94 08 ?? ?? ?? ?? 04 a1 48 ff c1 83 f9}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_AJ_2147982562_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.AJ!MTB"
        threat_id = "2147982562"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {89 f1 81 f1 ?? ?? ?? ?? 45 31 d2 8b c9 48 3b d1 41 0f 95 c2 48 8d 1d ?? ?? ?? ?? 4a 63 0c d3}  //weight: 10, accuracy: Low
        $x_6_2 = {2b ca 48 0f af e8 48 89 ee 48 d3 ee 48 33 f5 49 0f af f6 41 89 cd 81 c2 ?? ?? ?? ?? 89 d1 48 89 f0 48 d3 e8 48 33 c6 89 d5 31 d2 49 f7 f3 42 8a 44 1c}  //weight: 6, accuracy: Low
        $x_4_3 = {48 03 f8 48 8b d7 49 01 d1 49 8b c1 48 c1 e8 ?? 4c 31 c8 48 8b 4c 24 ?? 4c 01 c1 48 03 cb}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_E_2147984947_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.E!MTB"
        threat_id = "2147984947"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {f3 0f 6f 84 08 18 f4 00 00 0f 57 05 ?? ?? ?? ?? f3 0f 7f 44 04 40 48 83 c0 10 48 83 f8 20}  //weight: 20, accuracy: Low
        $x_10_2 = {8a 0a 49 8b c1 83 e0 0f 4c 03 ce 42 8a 84 18 80 f3 00 00 32 c1 88 02 48 03 d6 4c 2b d6}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_YDR_2147985050_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.YDR!MTB"
        threat_id = "2147985050"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 04 0a 34 5a 88 04 0b 48 ff c1 48 81 f9 80 43 0a 00 72 eb}  //weight: 1, accuracy: High
        $x_1_2 = {66 0f 6f ca 0f 57 c8 f3 0f 6f 44 0a 10 f3 0f 7f 0c 0b 66 0f 6f ca 0f 57 c8 f3 0f 6f 44 0a 20}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_F_2147985191_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.F!MTB"
        threat_id = "2147985191"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "mcmp_ghost.dll" ascii //weight: 1
        $x_1_2 = "[+] Successfully downloaded" ascii //weight: 1
        $x_1_3 = "[+] Injection Successful" ascii //weight: 1
        $x_1_4 = "MCMP Ghost Injector" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Injector_YDQ_2147985675_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Injector.YDQ!MTB"
        threat_id = "2147985675"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {66 0f 6f ca 0f 57 c8 f3 0f 6f 44 0a 10 f3 0f 7f 0c 0b 66 0f 6f ca 0f 57 c8 f3 0f 6f 44 0a 20}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

