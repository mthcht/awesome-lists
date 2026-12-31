rule Trojan_Win64_Mikey_SIB_2147807424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SIB!MTB"
        threat_id = "2147807424"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "31"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "ServiceMain" ascii //weight: 10
        $x_10_2 = "svchost.exe" wide //weight: 10
        $x_10_3 = "rundll32.exe" wide //weight: 10
        $x_1_4 = {45 33 c9 43 8a 3c 11 49 ff c1 4d 3b c8 7d ?? 43 8a 34 11 49 ff c1 eb ?? 41 bc ?? ?? ?? ?? 4d 3b c8 7d ?? 43 8a 2c 11 49 ff c1 eb ?? bb ?? ?? ?? ?? 44 8a f7 40 80 e7 ?? 40 8a c6 c0 e8 ?? 40 c0 e7 ?? 40 8a ce 40 0a f8 80 e1 ?? 40 8a c5 c0 e8 ?? c0 e1 ?? 41 c0 ee ?? 0a c8 40 8a c5 24 ?? 45 85 e4 74 ?? b1 ?? eb ?? 0f b6 d0 85 db b8 ?? ?? ?? ?? 0f 45 d0 41 0f b6 c6 4c 8d 35 ?? ?? ?? ?? 0f b6 c9 42 8a 04 30 41 83 c3 04 41 88 45 ?? 40 0f b6 c7 49 83 c5 ?? 42 8a 04 30 41 88 45 ?? 42 8a 0c 31 41 88 4d ?? 0f b6 ca ba ?? ?? ?? ?? 42 8a 0c 31 41 88 4d ?? 4d 3b c8 0f 8c}  //weight: 1, accuracy: Low
        $x_1_5 = {48 8b f2 4c 8b f9 4d 63 f0 48 8d 2d ?? ?? ?? ?? 44 8b ef 43 0f b6 54 3d ?? 48 8b cd ff 15 ?? ?? ?? ?? 43 0f b6 54 3d ?? 48 8b cd 48 8b d8 40 2a dd ff 15 ?? ?? ?? ?? 43 0f b6 54 3d ?? 4c 8b e0 48 8b cd 44 2a e5 ff 15 ?? ?? ?? ?? 43 0f b6 54 3d ?? 48 8b e8 48 8d 05 ?? ?? ?? ?? 48 8b c8 40 2a e8 ff 15 ?? ?? ?? ?? c0 e3 ?? 40 8a cd 4c 8b d8 48 8d 05 ?? ?? ?? ?? c0 e1 06 44 2a d8 41 8a c4 49 83 c5 ?? c0 e8 ?? 41 0a cb ff c7 0a c3 88 06 48 ff c6 40 80 fd ?? 74 ?? 40 c0 ed ?? 41 c0 e4 ?? ff c7 41 0a ec 40 88 2e 48 ff c6 41 80 fb ?? 74 ?? 88 0e ff c7 48 ff c6 48 8d 2d ?? ?? ?? ?? 4d 3b ?? 0f 8c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Mikey_AMBC_2147898723_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AMBC!MTB"
        threat_id = "2147898723"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {49 39 c7 74 ?? 8a 4c 05 d0 41 30 4c 05 00 48 ff c0 eb}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AMCD_2147898994_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AMCD!MTB"
        threat_id = "2147898994"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 8d 0c 30 41 ff c0 80 34 39 ?? 44 3b c0 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_CCFM_2147899647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.CCFM!MTB"
        threat_id = "2147899647"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {21 c9 89 8c 24 ?? ?? ?? ?? 4c 89 5c 24 50 66 8b 44 24 1e 66 83 f0 ff 66 89 84 24 ?? ?? ?? ?? 4c 89 b4 24 ?? ?? ?? ?? 8b 4c 24 20 69 c9 ?? ?? ?? ?? 89 8c 24 ?? ?? ?? ?? 4d 39 c3 0f 84}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_NM_2147903218_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.NM!MTB"
        threat_id = "2147903218"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 85 c0 0f 84 59 01 00 00 48 8d 7d c8 48 8b 8d c8 05 00 00 48 89 0f 4c 89 6f 08 48 89 47 10 48 89 c1}  //weight: 2, accuracy: High
        $x_1_2 = {45 31 ff 4c 89 bd b8 04 00 00 48 89 85 c0 04 00 00 48 83 a5 c8 04 00 00 00 49 8d 87 00 04 00 00 89 c1 81 e1 ff 1f 00 00 4c 89 fa 48 29 ca 48 81 c2 00 24 00 00 48 39 c2 41 b8 00 20 00 00 4c 0f 43 c2 48 85 c9 4c 0f 44 c0 4c 89 85 00 06 00 00}  //weight: 1, accuracy: High
        $x_1_3 = "RegSetValueExW" ascii //weight: 1
        $x_1_4 = "VirtualProtect" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_NM_2147903218_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.NM!MTB"
        threat_id = "2147903218"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 84 24 a0 00 00 00 48 8b d9 48 89 4c 24 20 48 8d 05 16 a9 10 00 48 89 44 24 40 48 c7 44 24 48 12 00 00 00 45 33 c0 48 8d 54 24 40 48 8d 4c 24 60 e8 66 ea fe ff 90 48 8d 8c 24 80 00 00 00 e8 08 87 00 00 90 4c 8d 44 24 60 48 8b d0}  //weight: 2, accuracy: High
        $x_1_2 = {48 8d 8c 24 80 00 00 00 e8 b9 53 00 00 90 48 8d 4c 24 60 e8 ae 53 00 00 48 8b c3 eb 05}  //weight: 1, accuracy: High
        $x_1_3 = "_decrypt_payments.txt" ascii //weight: 1
        $x_1_4 = "KillBrowserProcesses" ascii //weight: 1
        $x_1_5 = "_decrypt_cookies.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_HNS_2147905331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.HNS!MTB"
        threat_id = "2147905331"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {4e 00 61 00 6d 00 65 00 00 00 00 00 4c 00 61 00 75 00 6e 00 63 00 68 00 65 00 72 00 00 00 00 00 3a 00 09 00 01 00 46 00 69 00 6c 00 65 00 44 00 65 00 73 00 63 00 72 00 69 00 70 00 74 00 69 00 6f 00 6e 00 00 00 00 00 4c 00 61 00 75 00 6e 00 63 00 68 00 65 00 72 00}  //weight: 2, accuracy: High
        $x_2_2 = "C:\\Users\\mpx16\\source\\repos\\Launcher\\bin\\Release\\net8.0\\win-x64\\native\\Launcher.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AMI_2147907010_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AMI!MTB"
        threat_id = "2147907010"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {30 4c 24 62 30 4c 24 63 30 4c 24 64 30 4c 24 65 30 4c 24 66 30 4c 24 67 30 4c 24 68 30 4c 24 69 30 4c 24 6a 30 4c 24 6b 30 4c 24 6c 30 4c 24 6d 30 4c 24 6e 66 0f 73 d8 01 66 0f 7e c0 32 c1 49 8b c8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AMI_2147907010_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AMI!MTB"
        threat_id = "2147907010"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b df eb 38 48 8d 15 f3 a5 00 00 48 8b cb ff 15 9a 1e 00 00 48 85 c0 74 e6 48 8d 15 f6 a5 00 00 48 89 05 27 fb 00 00 48 8b cb ff 15 7e 1e 00 00 48 85 c0 74 ca}  //weight: 2, accuracy: High
        $x_2_2 = {ff 48 85 d2 7e 24 49 2b f6 4b 8b 8c eb 50 69 02 00 49 03 ce 42 8a 04 36 42 88 44 f9 3e ff c7 49 ff c6 48 63 c7 48 3b c2}  //weight: 2, accuracy: High
        $x_1_3 = "node_modules\\windo32lib\\build\\Release\\windo32lib.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AMY_2147907962_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AMY!MTB"
        threat_id = "2147907962"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 8b 4d df 89 45 d7 4d 85 c9 4c 89 75 ff 48 8d 45 e7 89 75 f7 48 89 44 24 30 4c 8d 45 d7 4d 0f 44 c7 44 89 7c 24 28 45 33 c9 4c 89 7c 24 20 33 d2 48 8d 4d f7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_CCHW_2147909905_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.CCHW!MTB"
        threat_id = "2147909905"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4c 0f 44 c5 89 6c 24 28 45 33 c9 48 89 6c 24 20 33 d2 48 8d 4c 24 60 ff 15}  //weight: 5, accuracy: High
        $x_5_2 = {8b 54 24 40 4c 8b cf 44 8b c6 48 8b cb ff 15}  //weight: 5, accuracy: High
        $x_1_3 = "modules\\win32crypted\\src\\win32decrypt" ascii //weight: 1
        $x_1_4 = "modules\\windo32lib\\src\\windo32lib" ascii //weight: 1
        $x_1_5 = "modules\\maximumpswd\\src\\maximumpswd" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_5_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Mikey_NB_2147915263_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.NB!MTB"
        threat_id = "2147915263"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {83 7d 00 00 0f 95 c0 88 07 b0 01 48 8b 4d 08 48 33 cd e8}  //weight: 10, accuracy: High
        $x_1_2 = "C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\powershell" ascii //weight: 1
        $x_1_3 = "$BlockedFromReflection" ascii //weight: 1
        $x_1_4 = "$disable regedit" ascii //weight: 1
        $x_1_5 = "$disable uac" ascii //weight: 1
        $x_1_6 = "$start with windows" ascii //weight: 1
        $x_1_7 = "hentai" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GMN_2147921671_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GMN!MTB"
        threat_id = "2147921671"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0a 59 b8 a4 42 30 f3 8a cb 5e 85 0a 24 a2 1a ef b7 20}  //weight: 5, accuracy: High
        $x_5_2 = {f6 03 1d 8f 41 5b 5a 91 33 50 10}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GMT_2147921673_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GMT!MTB"
        threat_id = "2147921673"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {21 4e 95 8c 62 45 03 87 ?? ?? ?? ?? 32 fd 2d}  //weight: 5, accuracy: Low
        $x_5_2 = {8e 04 73 19 a4 74 ?? ?? ?? ?? d0 31 2e e7 6d e2}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MKV_2147921732_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MKV!MTB"
        threat_id = "2147921732"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 89 f1 4c 6b d2 50 4c 01 d0 48 83 c0 40 44 33 18 44 89 de 89 f0 4c 03 8c 24 b0 00 00 00 89 4c 24 44 4c 89 c9 48 89 54 24 38 4c 89 c2 49 89 c0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_ASJ_2147922823_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.ASJ!MTB"
        threat_id = "2147922823"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {48 8b c8 ff 15 ?? ?? ?? ?? 45 33 c9 4c 89 64 24 28 4c 8d 05 ?? ?? ?? ?? 44 89 64 24 20 33 d2 33 c9 ff 15 ?? ?? ?? ?? 48 85 c0 75 1d 48 8d ?? ?? ?? ?? 00 4c 8b a4 24 a8 00 00 00 48 83 c4 70 41 5f 41 5e 5d e9 ?? ?? ?? ?? ba ff ff ff ff 48 8b c8 ff 15}  //weight: 4, accuracy: Low
        $x_1_2 = "ServiceMain" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GV_2147922829_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GV!MTB"
        threat_id = "2147922829"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "dir_watch.dll" ascii //weight: 3
        $x_3_2 = "cmdvrt32.dll" ascii //weight: 3
        $x_3_3 = "sbiedll.dll" ascii //weight: 3
        $x_3_4 = "api_log.dll" ascii //weight: 3
        $x_3_5 = "wpespy.dll" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_NE_2147923487_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.NE!MTB"
        threat_id = "2147923487"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "start cmd /C \"COLOR C && echo. Outdated version, contact fael#2081 && TIMEOUT 10 > nul" ascii //weight: 2
        $x_1_2 = "xxxx?xxxx????xxx" ascii //weight: 1
        $x_1_3 = "----------------%ld%s" ascii //weight: 1
        $x_1_4 = "security.dll" ascii //weight: 1
        $x_1_5 = "DecryptMessage" ascii //weight: 1
        $x_1_6 = "C:\\Windows\\KsDumperDriver.sys" ascii //weight: 1
        $x_1_7 = "AppData\\Local\\dnSpy" ascii //weight: 1
        $x_1_8 = "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs" ascii //weight: 1
        $x_1_9 = "\\examples\\Exe\\" ascii //weight: 1
        $x_1_10 = "netsh advfirewall firewall add rule name" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GZT_2147925149_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GZT!MTB"
        threat_id = "2147925149"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {5b 59 8b d1 32 fd 24}  //weight: 5, accuracy: High
        $x_5_2 = {14 1c 34 39 10 b0 ?? ?? ?? ?? 31 74 9a ?? 59 ?? ?? ?? ?? 54 5e f6 ed}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GTZ_2147925895_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GTZ!MTB"
        threat_id = "2147925895"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {f3 8b ec 60 97 30 68 ?? 63 fb 1c 61 0c ce 00 e1 e2 ?? 6a 85 30 00}  //weight: 10, accuracy: Low
        $x_10_2 = {30 24 73 1c f6 2b 31 03 f1 31 1f 09 d7 92 ?? fe 64 bc ?? ?? ?? ?? 21 cb 20 e2}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Mikey_GTK_2147927354_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GTK!MTB"
        threat_id = "2147927354"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {d3 e2 30 9e ?? ?? ?? ?? a3 ?? ?? ?? ?? ?? ?? ?? ?? d2 d0 54 a3 ?? ?? ?? ?? ?? ?? ?? ?? 6a d0 54 a3}  //weight: 5, accuracy: Low
        $x_5_2 = {f7 d1 c1 c9 ?? 44 31 4c 54 ?? 41 ff c9 ff c9 f7 d9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GTN_2147927474_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GTN!MTB"
        threat_id = "2147927474"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 e8 1a ee 29 3e c0 29 38}  //weight: 5, accuracy: High
        $x_5_2 = {88 29 30 11 0c e8 f3 0b a8 ?? ?? ?? ?? 2a 51 01 08 7e fe 02 0f}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GTS_2147927526_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GTS!MTB"
        threat_id = "2147927526"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {91 6b 94 c2 ?? ?? ?? ?? 21 89 e7 30 a7 ?? ?? ?? ?? 12 d0 5a f7 0c 31 ?? ?? ?? ?? 30 2c 41 3a 42}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GZN_2147927960_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GZN!MTB"
        threat_id = "2147927960"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4c 26 8b 34 df 63 41 ?? ?? bd ?? ?? ?? ?? 6d 44 21 6f ?? 86 5d ?? 32 4c c3 ?? 30 28 32 ec 08 52 ?? 54 5a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GVT_2147928357_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GVT!MTB"
        threat_id = "2147928357"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8e 1f 1b 74 e2 dc 8a 3f 28 26 3e 32 f9 13 ca}  //weight: 5, accuracy: High
        $x_5_2 = {34 0d 89 50 ed 53 31 b0 a6 ba}  //weight: 5, accuracy: High
        $x_10_3 = {12 73 fd 33 58 a9 32 7f 54 5a 46 f3 c0 3a 65 f3 31 48 e6 49 66 38 22 92}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_5_*))) or
            ((1 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Mikey_GCN_2147928626_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GCN!MTB"
        threat_id = "2147928626"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {03 d0 0f be c2 6b d0 ?? 0f b6 c1 02 c0 ff c1 41 2a d0 80 c2 ?? 02 d0 41 30 51 ?? 83 f9}  //weight: 10, accuracy: Low
        $x_10_2 = {9f a4 2b d7 7d 27 2e d6 9f a4 2f d7 5a 27 2e d6 17 5f 2f d7 55 27 2e d6 5c 27 2f d6 a5 27 2e d6 4f a3 27 d7 5d 27 2e d6 4f a3 d1 d6 5d 27 2e d6 4f a3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Mikey_NIT_2147929715_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.NIT!MTB"
        threat_id = "2147929715"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b 57 08 48 03 dd 44 8b 47 04 48 8b cb 48 03 d0 e8 ?? ?? 1a 00 89 5f fc 49 8b 06 ff c6 48 83 c7 28 0f b7 48 06 3b f1}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_NFA_2147933512_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.NFA!MTB"
        threat_id = "2147933512"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "etPropWriteInt" ascii //weight: 2
        $x_1_2 = {48 8d 6c 24 b9 48 81 ec c0 00 00 00 48 8b 05 b9 b8 01 00 48 33 c4 48 89 45 3f 4c 8b f1 83 fa 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GNN_2147935234_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GNN!MTB"
        threat_id = "2147935234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {55 ed 69 83 ?? ?? ?? ?? 50 ed 06 83 54 ec 6f 83 55 ?? 18 82 54 ec 24 fb 55 ed}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AE_2147942105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AE!MTB"
        threat_id = "2147942105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 8a 00 8d 0c 3a 42 30 04 21 ff c2 49 ff c0 3b d3 72}  //weight: 10, accuracy: High
        $x_5_2 = {48 8d 54 24 ?? 48 03 d7 48 ff c7 41 8a 04 11 34 ?? 88 02 49 3b f8 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MZL_2147942170_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MZL!MTB"
        threat_id = "2147942170"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 89 c9 83 f1 ff 81 e1 1e a6 7f 9b 41 ba ff ff ff ff 41 81 f2 1e a6 7f 9b 45 21 d1 44 89 c2 83 f2 ff 81 e2 1e a6 7f 9b 45 21 d0 44 09 c9 44 09 c2 31 d1 88 08 e9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AKV_2147943413_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AKV!MTB"
        threat_id = "2147943413"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4c 8b d2 45 33 c9 4c 2b d1 4c 8b c1 b8 a1 a0 a0 a0 41 f7 e1 c1 ea 05 0f be c2 6b c8 33 41 8a c1 41 ff c1 2a c1 04 32 43 32 04 10 41 88 00 49 ff c0 41 83 f9 0d 7c d5}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_HMZ_2147945518_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.HMZ!MTB"
        threat_id = "2147945518"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 89 e7 4c 8b a4 24 ?? ?? ?? ?? 41 30 04 24 49 ff c4 4c 89 a4 24 ?? ?? ?? ?? 4c 3b a4 24 58 01 00 00 48 b8 aa a2 91 e3 af 8c 39 12 4d 89 fc 49 89 d7 48 ba 83 8e 8e dd af 8c 39 12 48 0f 44 c2 4c 89 fa 4d 89 e7 41 89 fc 48 89 cf e9 ba}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AHC_2147945647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AHC!MTB"
        threat_id = "2147945647"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b 4f 24 49 03 cb 42 0f b7 14 51 8b 4f 1c 49 03 cb 8b 04 91 48 8d 15 28 ff ff ff 49 8b 0e 49 03 c3 ff d0}  //weight: 2, accuracy: High
        $x_3_2 = {38 8b 4e 24 49 03 cb 42 0f b7 14 51 8b 4e 1c 49 03 cb 8b 04 91 49 03 c3 48 8d}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LMB_2147946480_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LMB!MTB"
        threat_id = "2147946480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {8b 7c 24 24 83 c9 ff 33 c0 8b f7 f2 ae f7 d1 49 6a 01 8b e9 8d 4c 24 18 55}  //weight: 15, accuracy: High
        $x_10_2 = {8b 44 24 10 8b 54 24 38 8b c8 c1 e9 10 89 0a 8b 4c 24 3c 25 ff ff 00 00 89 01}  //weight: 10, accuracy: High
        $x_5_3 = {8b 44 24 08 81 ec 28 06 00 00 53 8b d9 56 57 8b 73 08 8b 7b 04 8b 53 0c 8b c8 46 03 fa 8b d1 89 73 08 8b b4 24 38 06 00 00 c1 e9 02 f3 a5 8b ca 83 e1 03}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LMC_2147946634_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LMC!MTB"
        threat_id = "2147946634"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {4c 8b 40 30 4c 89 85 18 02 00 00 49 63 40 3c 4a 8b 8c 00 88 00 00 00 44 8b c9 48 89 8d 78 02 00 00 4d 03 c8 4c 89 8d 20 02 00 00 48 c1 e9 20 89 8d 10 02 00 00 4d 3b c8}  //weight: 20, accuracy: High
        $x_10_2 = {0f be c8 41 33 c8 44 69 c1 43 01 00 00 0f b6 02 48 8d 52 01 84 c0}  //weight: 10, accuracy: High
        $x_5_3 = {4c 89 9d c0 00 00 00 49 8b db 48 89 9d c8 00 00 00 49 8b c3 4c 8b 40 30 4c 89 45 68 49 63 40 3c 4a 8b 8c 00 88 00 00 00 44 8b d1 48 89 4d 10 4d 03 d0 4c 89 55 70 48 c1 e9 20 89 4d 60 4d 3b d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXA_2147946827_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXA!MTB"
        threat_id = "2147946827"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {44 0f b7 00 66 45 85 c0 74 27 66 44 89 01 44 0f b7 40 02 66 45 85 c0 74 18 66 44 89 41 02 48 83 c0 04 48 83 c1 04 83 c2 02 81 fa 04 01 00 00 7c cf}  //weight: 3, accuracy: High
        $x_2_2 = {8b c1 99 2b c2 d1 f8 ff c8 4c 8b c6 41 80 fb 2d 41 0f 94 c0 48 63 d8 4c 3b c3}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LMF_2147948447_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LMF!MTB"
        threat_id = "2147948447"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b 44 24 74 89 44 24 60 65 48 8b 04 25 58 00 00 00 41 8b c9 41 ba 98 12 00 00 48 8b 14 c8 b9 a0 12 00 00 8b 04 11 a8 01}  //weight: 10, accuracy: High
        $x_20_2 = {48 b8 fb 82 e4 08 c1 3b e9 c5 48 89 44 24 30 48 8b 44 24 30 48 89 4c 24 30 49 8d 4b 98 48 89 44 24 50 48 8b 44 24 30 c5 fe 6f 44 24 60 48 89 44 24 58 c5 fd ef 4c 24 40}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LMG_2147948756_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LMG!MTB"
        threat_id = "2147948756"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "33"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {66 89 84 24 a6 01 00 00 c6 84 24 a8 01 00 00 88 c6 84 24 a9 01 00 00 95 c6 84 24 aa 01 00 00 7d c6 84 24 ab 01 00 00 86 c6 84 24 ac 01 00 00 7d c6 84 24 ad 01 00 00 d3 c6 84 24 ae 01 00 00 67 c6 84 24 af 01 00 00 5b}  //weight: 20, accuracy: High
        $x_10_2 = {66 89 84 24 a6 00 00 00 c6 84 24 a8 00 00 00 91 c6 84 24 a9 00 00 00 40 c6 84 24 aa 00 00 00 28 c6 84 24 ab 00 00 00 97 c6 84 24 ac 00 00 00 c7 c6 84 24 ad 00 00 00 c6 c6 84 24 ae 00 00 00 97 c6 84 24 af 00 00 00 67}  //weight: 10, accuracy: High
        $x_3_3 = "[+] Decrypted AES Key (hex)" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXB_2147949265_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXB!MTB"
        threat_id = "2147949265"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 c7 83 90 00 00 00 00 00 00 00 48 c7 83 98 00 00 00 08 00 00 00 48 c7 83 a0 00 00 00 00 00 00 00 c6 83 03 01 00 00 01 c6 83 01 01 00 00 00}  //weight: 2, accuracy: High
        $x_1_2 = "src\\modules\\browser\\injection\\injector.rs" ascii //weight: 1
        $x_1_3 = "src\\modules\\browser\\crypto\\decrypt.rs" ascii //weight: 1
        $x_1_4 = "--wallet-download" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_PCW_2147950022_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.PCW!MTB"
        threat_id = "2147950022"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "netsh advfirewall firewall add rule name" ascii //weight: 1
        $x_1_2 = "schannel: failed to decrypt data, need more data" ascii //weight: 1
        $x_1_3 = "EMOTE / AVATAR HACK ( ON . OFF )" ascii //weight: 1
        $x_1_4 = "MAHON FREE VRS.pdb" ascii //weight: 1
        $x_1_5 = "CAMERA HACK" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AR_2147951148_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AR!MTB"
        threat_id = "2147951148"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_14_1 = {48 8d 4c 24 30 48 03 c8 41 0f b6 54 08 ?? 32 11 88 54 04 20 48 ff c0 48 83 f8}  //weight: 14, accuracy: Low
        $x_6_2 = {d3 ea 49 ff c2 66 43 33 54 0b fe 6b c8 ?? 66 03 cb 66 33 d1 66 41 89 51 fe 4d 3b d0 72}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AR_2147951148_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AR!MTB"
        threat_id = "2147951148"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8b 94 24 80 01 00 00 48 8d 4c 24 5c e8 ?? ?? ?? ?? ?? ?? ?? ?? 44 8b 44 24 38 33 d2 b9 01 00 00 00 ff 15 ?? ?? ?? ?? 48 89 44 24 28 48 83 7c 24 28 00 74 ?? 33 d2 48 8b 4c 24 28}  //weight: 10, accuracy: Low
        $x_8_2 = {c7 84 24 ec 00 00 00 88 13 00 00 48 8d 84 24 88 00 00 00 48 8b f8 33 c0 b9 ?? ?? ?? ?? f3 aa c7 84 24 88 00 00 ?? ?? ?? ?? 00 c7 84 24 a0 00 00 00 03 00 00 00 48 8d 84 24 d8 00 00 00}  //weight: 8, accuracy: Low
        $x_7_3 = "wms temp.exe" ascii //weight: 7
        $x_15_4 = "C:\\miner_log.txt" ascii //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXC_2147951251_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXC!MTB"
        threat_id = "2147951251"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 89 45 00 48 8b 45 00 48 89 45 38 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 66 0f 6f 55 30 48 89 45 00 48 8b 45 00 48 89 45 40}  //weight: 3, accuracy: Low
        $x_2_2 = {48 8d 45 20 f3 0f 7f 85 90 00 00 00 48 0f 47 45 20 44 88 a5 80 00 00 00 44 88 20 48 8d 84 24 98 01 00 00 48 8b 38}  //weight: 2, accuracy: High
        $x_1_3 = {48 8d 54 24 70 4c 89 6c 24 30 4c 89 6c 24 28 45 33 c9 48 89 54 24 20 41 b8 ?? ?? ?? ?? 41 8b 56 10 ff d0 8b 7c 24 70 4d 89 2f 4d 89 6f 08}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_KK_2147951387_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.KK!MTB"
        threat_id = "2147951387"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 10 48 d3 e2 48 09 d5 48 83 c1 08 48 ff c0 48 83 f9 40}  //weight: 20, accuracy: High
        $x_10_2 = {44 8a 84 14 30 01 00 00 44 30 04 11 48 ff c2 49 39 d1}  //weight: 10, accuracy: High
        $x_5_3 = {45 31 fa 41 c1 c2 10 44 01 d6 41 31 f6 41 c1 c6 0c 45 01 f7 44 89 7c 24 24 45 31 fa 41 c1 c2 08 44 01 d6 41 31 f6 41 c1 c6 07 ff ca}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_KK_2147951387_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.KK!MTB"
        threat_id = "2147951387"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "VBoxGuest.sys" ascii //weight: 1
        $x_2_2 = "vmhgfs.sys" ascii //weight: 2
        $x_3_3 = "WDAGUtilityAccount" ascii //weight: 3
        $x_4_4 = "ImageDownloader" ascii //weight: 4
        $x_5_5 = {73 74 61 72 74 20 43 3a 5c 55 73 65 72 73 5c [0-16] 5c 44 6f 63 75 6d 65 6e 74 73 5c [0-16] 2e 6a 70 67}  //weight: 5, accuracy: Low
        $x_6_6 = {70 6f 77 65 72 73 68 65 6c 6c 2e 65 78 65 20 2d 45 6e 63 6f 64 65 64 43 6f 6d 6d 61 6e 64 20 [0-21] 30}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AC_2147951443_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AC!MTB"
        threat_id = "2147951443"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {45 33 db 4c 8b d1 41 8b c3 41 b8 c0 02 00 00 41 ?? ?? ?? 44 39 59 10 ?? ?? 48 63 41 10 48 83 c8 01 48 0f bd c8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_NKD_2147951509_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.NKD!MTB"
        threat_id = "2147951509"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "http://178.16.53.7/bcl.pfx" ascii //weight: 2
        $x_2_2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 2
        $x_1_3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced" ascii //weight: 1
        $x_1_4 = "dsofjsdopifjsdoipfjxx" ascii //weight: 1
        $x_1_5 = "ReflectiveLoader" ascii //weight: 1
        $x_1_6 = "InternetOpenUrlW" ascii //weight: 1
        $x_1_7 = "InternetReadFile" ascii //weight: 1
        $x_1_8 = "WriteProcessMemory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LMH_2147952089_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LMH!MTB"
        threat_id = "2147952089"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {4c 89 d2 33 c9 48 f7 da 48 c1 fa 04 48 c1 ea 3b 49 2b d2 48 c1 ea 05 48 f7 da 41 33 00 ff c1 44 0f b6 d0}  //weight: 20, accuracy: High
        $x_5_2 = {44 8b 0a 4c 8b 52 bc 44 8b 42 dc 8b 4a ec 41 8d 51 01 41 83 c1 03 41 89 95 94 00 00 00 41 d3 e0 47 0f b6 1c 0a 45 33 c3 49 8d 4d 68 4c 8b 09 44 23 41 14 44 89 41 08 44 8b 51 e4 49 23 d2 47 0f b7 1c 41 4c 8b 41 f8 66 45 89 1c 50}  //weight: 5, accuracy: High
        $x_20_3 = {48 8b 57 50 8a 87 94 00 00 00 30 04 0a 48 ff c1 48 3b 4f 58}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Mikey_SXD_2147952583_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXD!MTB"
        threat_id = "2147952583"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {66 c7 45 aa 33 34 c7 45 b4 64 65 66 00 66 c7 45 a7 30 31 66 c7 45 af 38 39 66 c7 45 b2 62 63 66 c7 45 ad 36 37 c6 45 b1 61 c6 45 a9 32 c6 45 ac 35}  //weight: 5, accuracy: High
        $x_3_2 = {c7 45 d0 bd 42 73 8c c7 45 d4 13 94 a4 28 c7 45 d8 63 1d 25 42 c7 45 dc 41 35 1d 86}  //weight: 3, accuracy: High
        $x_2_3 = {48 8b 54 24 40 48 83 fa ?? 49 0f 43 c8 48 8b 74 24 38 48 03 f1 48 8d 7c 24 28 48 83 fa ?? 49 0f 43 f8 33 ed}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MCJ_2147952910_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MCJ!MTB"
        threat_id = "2147952910"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {73 73 70 69 63 6c 69 2e 41 63 71 75 69 72 65 43 72 65 64 65 6e 74 69 61 6c 73 48 61 6e 64 6c 65 41 00 41 63 71 75 69 72 65 43 72 65 64 65 6e 74 69 61 6c 73 48 61 6e 64 6c 65 57 [0-31] 41 63 71 75 69 72 65 43 72 65 64 65 6e 74 69 61 6c 73 48 61 6e 64 6c 65 57}  //weight: 3, accuracy: Low
        $x_1_2 = {48 83 ec 28 48 8d 0d}  //weight: 1, accuracy: High
        $x_1_3 = {69 63 6c 69 2e 41 63 63 65 70 74 53 65 63 75 72 69 74 79 43 6f 6e 74 65 78 74 00 41 63 71 75 69 72 65 43 72 65 64 65 6e 74 69 61 6c 73 48 61 6e 64 6c 65 41 00 43 3a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BAA_2147953574_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAA!MTB"
        threat_id = "2147953574"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {50 45 00 00 64 86 0d 00 bf 9a 77 68 2a a0 24 86 00 00 00 00 f0 00 22 00 0b 02 0e 2c 00 e0 0f 00 00 90 06 00 00 00 00 00 58}  //weight: 10, accuracy: High
        $x_10_2 = {84 de 0f 00 00 10 00 00 00 a4 08 00 00 06 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60}  //weight: 10, accuracy: High
        $x_10_3 = {0c 32 05 00 00 f0 0f 00 00 86 02 00 00 aa 08 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
        $x_10_4 = {ec a4 00 00 00 30 15 00 00 0a 00 00 00 30 0b 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MEG_2147953614_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MEG!MTB"
        threat_id = "2147953614"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 2b df 48 8d 14 39 4c 8b c6 4c 2b c1 66 66 0f 1f 84 00 00 00 00 00 0f b6 04 1a 48 8d 52 ?? 34 fb 88 42 ff 49 83 e8 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AHG_2147954273_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AHG!MTB"
        threat_id = "2147954273"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {20 20 20 00 20 20 20 20 00 00 07 00 00 10 00 00 00 cc 02 00 00 10}  //weight: 10, accuracy: High
        $x_20_2 = {c0 2e 69 64 61 74 61 20 20 00 10 00 00 00 20 07 00 00 02 00 00 00 de 02}  //weight: 20, accuracy: High
        $x_30_3 = {2e 70 64 61 74 61 00 49 00 30 00 00 00 ?? 62 00 00 22 00 00 00 ?? 23}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AD_2147954450_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AD!MTB"
        threat_id = "2147954450"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 74 24 10 89 f7 40 2a 7c 24 08 40 32 7c 24 04 40 f6 df 48 39 ca be 58 00 00 00 41 0f 42 f0 4a 8b 34 0e 4c 01 d6 48 89 d3 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AHI_2147954616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AHI!MTB"
        threat_id = "2147954616"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {78 48 8b 47 ?? 48 89 45 ?? 48 8b 5f ?? 48 89 5d 88 4c 89 27 4c 89 67 08 4c 89 67 10 eb}  //weight: 30, accuracy: Low
        $x_30_2 = {80 48 8b 47 ?? 48 89 45 ?? 48 8b 5f ?? 48 89 5d 90 4c 89 3f 4c 89 7f 08 4c 89 7f 10 eb}  //weight: 30, accuracy: Low
        $x_20_3 = "discriminator\"\\s*:\\s*\"([" ascii //weight: 20
        $x_10_4 = "[\\w-]{24,26}\\.[\\w-]{6}\\.[\\w-]{27,110}" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_20_*) and 1 of ($x_10_*))) or
            ((2 of ($x_30_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Mikey_MK_2147954931_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MK!MTB"
        threat_id = "2147954931"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {41 0f b7 45 16 c1 e8 0d 83 e0 01 4c 89 66 28 89 46 20 48 8b 84 24 c0 00 00 00 48 89 46 38 48 8b 84 24 c8 00 00 00 48 89 46 40 48 8b 84 24 d0 00 00 00 48 89 46 48 4c 89 7e 30 48 89 6e 58}  //weight: 15, accuracy: High
        $x_10_2 = {0f 57 c8 66 0f 7f 8d a0 00 00 00 48 89 45 50 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 8b 4d 50 48 89 4d 30 48 89 45 50 48 8b 4d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GTF_2147955311_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GTF!MTB"
        threat_id = "2147955311"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {44 8b c6 4c 8b ce 40 88 70 ?? 42 0f b6 54 0d ?? 42 32 54 0d ?? 4d 8d 49 01 49 63 c8 41 ff c0 88 14 01 41 83 f8 73}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MKD_2147955371_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MKD!MTB"
        threat_id = "2147955371"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {8b 03 83 c9 ff 41 ff c9 41 2b c2 41 2b ca 48 8d 5b 04 3b c1}  //weight: 15, accuracy: High
        $x_10_2 = {8b 16 44 8b 0b 41 ff cb 03 d0 48 8d 5b 04 48 8d 76 04 4c 0f af cd 4d 8b d1 41 89 10 49 c1 fa 20}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MKA_2147955807_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MKA!MTB"
        threat_id = "2147955807"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {0f b6 c0 41 8b c8 2b c8 8b c1 49 8d 49 01 99 33 c2 2b c2 3c 01 41 0f b6 c0 49 0f 45 c9}  //weight: 15, accuracy: High
        $x_10_2 = {0f b6 44 33 01 0f b6 0c 33 2b c1 99 33 c2 2b c2 3c 01 ?? ?? 48 8b 07 89 5c 87 08 48 ff 07}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LMI_2147955978_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LMI!MTB"
        threat_id = "2147955978"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4e 0f be 8c 19 68 16 03 00 42 0f b6 8c 19 78 16 03 00 49 2b d1 8b 42 fc d3 e8 48 89 57 08 89 47 18 0f b6 0a 49 8b d2 83 e1 0f 4e 0f be 84 19 68 16 03 00 42 0f b6 8c 19 78 16 03 00 49 2b d0 49 2b d1 8b 42 fc d3 e8 89 47 1c 48 89 57 08 0f b6 0a ba 00 00 00 00 83 e1 0f}  //weight: 10, accuracy: High
        $x_10_2 = {42 0f b6 8c 21 78 06 01 00 49 2b d1 8b 42 fc 48 89 53 08 d3 e8 89 43 18 0f b6 0a 49 8b d3 83 e1 0f 4e 0f be 84 21 68 06 01 00 42 0f b6 8c 21 78 06 01 00 49 2b d0 49 2b d1 8b 42 fc d3 e8 48 89 53 08 89 43 1c 0f b6 0a 83 e1 0f 4a 0f be 84 21 68 06 01 00 42 0f b6 8c 21 78 06 01 00 4c 2b d8 4d 2b d8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Mikey_BAB_2147956086_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAB!MTB"
        threat_id = "2147956086"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {5e 7d 06 00 00 10 00 00 00 06 03 00 00 06 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60}  //weight: 10, accuracy: High
        $x_10_2 = {ae 3b 02 00 00 90 06 00 00 92 00 00 00 0c 03 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
        $x_10_3 = {50 3b 00 00 00 d0 08 00 00 06 00 00 00 9e 03 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0}  //weight: 10, accuracy: High
        $x_10_4 = {88 47 00 00 00 10 09 00 00 2a 00 00 00 a4 03 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BAC_2147956469_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAC!MTB"
        threat_id = "2147956469"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {2c aa 54 00 00 10 00 00 00 6c 23 00 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60}  //weight: 10, accuracy: High
        $x_10_2 = {ee aa 10 00 00 c0 54 00 00 14 06 00 00 70 23 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
        $x_10_3 = {a4 49 01 00 00 70 65 00 00 3a 00 00 00 84 29 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0}  //weight: 10, accuracy: High
        $x_10_4 = {80 00 00 00 00 c0 66 00 00 02 00 00 00 be 29 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_ATR_2147956471_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.ATR!MTB"
        threat_id = "2147956471"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {e0 00 02 01 0b 01 0e 25 00 76 02 00}  //weight: 6, accuracy: High
        $x_4_2 = {60 08 00 00 10 00 00 00 94 05 00 00 10 00}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AHJ_2147956515_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AHJ!MTB"
        threat_id = "2147956515"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0b 01 0e 25 00 76 02 00 00 28 06 00 00 00 00 00 00 ?? ?? 00 00 10}  //weight: 30, accuracy: Low
        $x_20_2 = {56 80 08 00 6a 00 00 00 00 70 08 00 10 03}  //weight: 20, accuracy: High
        $x_10_3 = {2e 69 64 61 74 61 20 20 00 10 00 00 00 80 08 00 00 02 00 00 00 a6 05}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BAD_2147956559_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAD!MTB"
        threat_id = "2147956559"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {ae 3b 02 00 00 90 06 00 00 92 00 00 00 0c 03 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
        $x_10_2 = {50 3b 00 00 00 d0 08 00 00 06 00 00 00 9e 03 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0}  //weight: 10, accuracy: High
        $x_10_3 = {88 47 00 00 00 10 09 00 00 2a 00 00 00 a4 03 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
        $x_10_4 = {3c 00 00 00 00 60 09 00 00 02 00 00 00 ce 03 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BAE_2147956640_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAE!MTB"
        threat_id = "2147956640"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {2e 62 35 75 00 00 00 00 3e 17 ae 00 00 b0 43 00}  //weight: 10, accuracy: High
        $x_10_2 = {20 00 00 60 2e 5e 40 6f 00 00 00 00 18 1c 00 00 00 d0 f1 00 00 1e 00 00 00 04}  //weight: 10, accuracy: High
        $x_10_3 = {2e 73 72 4e 00 00 00 00 44 b9 25 01 00 f0 f1 00 00 ba 25 01 00 22}  //weight: 10, accuracy: High
        $x_10_4 = {60 00 00 68 2e 72 73 72 63 00 00 00 98 e2 01 00 00 b0 17 02 00 e4 01 00 00 dc 25 01}  //weight: 10, accuracy: High
        $x_10_5 = {2e 72 65 6c 6f 63 00 00 b0 00 00 00 00 a0 19 02 00 02 00 00 00 c0 27 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BAF_2147956953_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAF!MTB"
        threat_id = "2147956953"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {f0 01 00 00 f0 2f 00 00 36 01}  //weight: 10, accuracy: High
        $x_10_2 = {2e 72 73 72 63 00 00 00 00 20 00 00 00 e0 31 00 00 12}  //weight: 10, accuracy: High
        $x_10_3 = {d0 29 00 00 00 32 00 00 fc 02}  //weight: 10, accuracy: High
        $x_10_4 = {40 00 00 e0 2e 64 61 74 61 00 00 00 00 ?? 10 00 00 d0 5b}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_PGMK_2147957140_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.PGMK!MTB"
        threat_id = "2147957140"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 d1 41 c1 c0 0f 41 8b cb c1 e9 03 33 d1 8b cb 03 fa c1 c1 0d 03 78 e4 44 33 c1 41 03 f9 c1 eb 0a 89 38 44 33 c3 44 8b 48 c8 41 8b d1 c1 c2 0e 41 8b c9 c1 c9 07 33 d1 41 c1 e9 03 41 33 d1 43 8d 0c 06 03 d1 41 03 d3 89 50 04 49 83 ef 01 0f 85}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BAG_2147957257_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAG!MTB"
        threat_id = "2147957257"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {20 20 20 20 20 20 20 20 38 09 00 00 00 20 46 00 00 06 00 00 00 dc 42}  //weight: 10, accuracy: High
        $x_10_2 = {2e 72 73 72 63 00 00 00 58 f7 00 00 00 30 46 00 00 f8 00 00 00 e2 42}  //weight: 10, accuracy: High
        $x_10_3 = {2e 69 64 61 74 61 00 00 00 10 00 00 00 30 47 00 00 02 00 00 00 da 43}  //weight: 10, accuracy: High
        $x_10_4 = {2e 74 6c 73 00 00 00 00 00 30 00 00 00 40 47 00 00 26 00 00 00 dc 43}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BAG_2147957257_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAG!MTB"
        threat_id = "2147957257"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {40 2e 72 73 72 63 00 00 00 58 f7 00 00 00 30 46 00 00 f8 00 00 00 e2 42}  //weight: 10, accuracy: High
        $x_10_2 = {2e 69 64 61 74 61 00 00 00 10 00 00 00 30 47 00 00 02 00 00 00 da 43}  //weight: 10, accuracy: High
        $x_10_3 = {2e 74 68 65 6d 69 64 61 00 20 35 00 00 70 47 00 00 20 35 00 00 02 44}  //weight: 10, accuracy: High
        $x_10_4 = {2e 72 65 6c 6f 63 00 00 00 10 00 00 00 90 7c 00 10 00 00 00 00 22 79}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BAG_2147957257_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAG!MTB"
        threat_id = "2147957257"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {2e 69 64 61 74 61 00 00 00 20 00 00 00 20 08 00 00 02 00 00 00 d6 07}  //weight: 10, accuracy: High
        $x_10_2 = {2e 72 73 72 63 00 00 00 00 20 00 00 00 40 08 00 00 ?? 00 00 00 d8 07}  //weight: 10, accuracy: Low
        $x_10_3 = {2e 74 68 65 6d 69 64 61 00 c0 76 00 00 60 08 00 00 00 00 00 00 ?? 07}  //weight: 10, accuracy: Low
        $x_10_4 = {2e 62 6f 6f 74 00 00 00 00 ?? ?? 00 00 20 7f 00 00 ?? ?? 00 00 ?? 07}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_NP_2147957462_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.NP!MTB"
        threat_id = "2147957462"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ff c7 48 63 cf 48 8d 55 ?? 48 03 d1 0f b6 0a 41 88 08 44 88 0a 41 0f b6 10 49 03 d1 0f b6 ca 0f b6 54 0d ?? 41 30 12 49 ff c2 49 83 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SX_2147957567_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SX!MTB"
        threat_id = "2147957567"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "32"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {44 8b 84 24 40 01 00 00 45 85 c0 74 41 48 89 7c 24 20 4c 8d 8c 24 c8 01 00 00 48 8d 94 24 40 03 00 00 48 8b cb ff 15 ?? ?? ?? ?? 4c 8d 8c 24 40 01 00 00 41 b8 ?? ?? ?? ?? 48 8d 94 24 40 03 00 00 49 8b ce ff 15 ?? ?? ?? ?? 85 c0 75 b2}  //weight: 20, accuracy: Low
        $x_10_2 = {4c 8d 84 24 68 01 00 00 48 83 bc 24 80 01 00 00 ?? 4c 0f 47 84 24 68 01 00 00 89 7c 24 28 48 89 7c 24 20 45 33 c9 48 8d 15 ?? ?? ?? ?? 33 c9 ff 15}  //weight: 10, accuracy: Low
        $x_1_3 = "chr.exe" ascii //weight: 1
        $x_1_4 = "ExLoader" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_ARAX_2147957580_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.ARAX!MTB"
        threat_id = "2147957580"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b c2 83 e0 1f 41 0f b6 04 00 30 04 17 ff c2 41 3b d6 72 ec}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_ARAX_2147957580_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.ARAX!MTB"
        threat_id = "2147957580"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "VBoxGuest.sys" ascii //weight: 2
        $x_2_2 = "vmhgfs.sys" ascii //weight: 2
        $x_2_3 = "\\msiexec.exe" ascii //weight: 2
        $x_2_4 = "WDAGUtilityAccount" ascii //weight: 2
        $x_2_5 = "ImageDownloader" ascii //weight: 2
        $x_2_6 = "powershell.exe -EncodedCommand cwB0AGEAcgB0" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_ARR_2147957636_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.ARR!MTB"
        threat_id = "2147957636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 0f b6 c9 41 32 0c 02 88 08 48 8d 40 01 48 83 ea}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_ARR_2147957636_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.ARR!MTB"
        threat_id = "2147957636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {0f 57 c2 48 8d 04 0e 0f 57 ca f3 0f 7f 41 b0 f3 0f 6f 44 0f d0 f3 0f 7f 49 c0 0f 57 c2 f3 0f 6f 4c 0f}  //weight: 9, accuracy: High
        $x_11_2 = {41 0f b6 c9 41 32 0c 02 88 08 48 8d 40 ?? 48 83 ea 01 75}  //weight: 11, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_ARR_2147957636_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.ARR!MTB"
        threat_id = "2147957636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {40 8a cf 0f b6 c1 48 8d 0c c0 0f b6 43 ?? 48 03 c8 83 e1}  //weight: 2, accuracy: Low
        $x_8_2 = "%s\\event_fetcher.exe" wide //weight: 8
        $x_10_3 = "del /f /q \"%s\\*.exe\"" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MKB_2147958296_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MKB!MTB"
        threat_id = "2147958296"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {44 0f b6 0b 4c 8d 05 2d 93 01 00 ba 03 00 00 00 48 8b cf ?? ?? ?? ?? ?? 48 83 c7 04 48 8d 5b 01 48 83 ee 01}  //weight: 15, accuracy: Low
        $x_10_2 = {48 85 c0 c7 44 24 28 ?? 00 00 00 4c 8d 8d ?? ?? 00 00 48 89 7c 24 ?? 4c 0f 44 cf 4c 8d 44 24 ?? 33 c9 48 8d 15 8a 88 01}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_PGMI_2147958416_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.PGMI!MTB"
        threat_id = "2147958416"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {42 0f 10 04 06 42 0f 10 4c 06 10 42 0f 10 14 00 0f 57 d0 42 0f 10 44 00 10 0f 57 c1 42 0f 11 14 07 42 0f 11 44 07 10 49 83 c0 ?? 4c 39 c2 75 d0}  //weight: 5, accuracy: Low
        $x_5_2 = {46 8b 0c 00 46 33 0c 06 46 89 0c 07 49 83 c0 ?? 4c 39 c2 75 eb}  //weight: 5, accuracy: Low
        $x_5_3 = {46 0f b6 14 00 46 32 14 06 46 88 14 07 49 ff c0 49 ff c9 75 eb}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AHK_2147958507_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AHK!MTB"
        threat_id = "2147958507"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {b6 c0 8b 4c 24 04 33 c8 8b c1 48 63 0c 24 48 8b 54 24 30 66 89 04 4a eb b4 48 83 c4 28 c3 48 89}  //weight: 30, accuracy: High
        $x_20_2 = {44 bc c0 f0 2c 94 88 a8 d4 2c 10 20 3c 84 58 58 64 9c 60 50 4c 74 28 08 f4 0c b0 80 5c 64 f8 b8}  //weight: 20, accuracy: High
        $x_10_3 = {04 fc 80 30 ec d4 48 e8 94 6c d0 60 fc c4 18 98 24 dc 20 90 0c b4 e8 48 b4 4c 70 c0 1c a4 b8 f8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AML_2147958828_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AML!MTB"
        threat_id = "2147958828"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {68 74 74 70 3a 00 2f 00 2f 00 31 00 39 00 36 00 2e 00 32 00 35 00 31 00 2e 00 31 00 30 00 37 00 2e 00 39 00 34 00 3a 00 35 00 35 00 35 00 33 00 2f 00 [0-47] 5f 00 62 00 75 00 69 00 6c 00 64 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
        $x_3_2 = {68 74 74 70 3a 2f 2f 31 39 36 2e 32 35 31 2e 31 30 37 2e 39 34 3a 35 35 35 33 2f [0-47] 5f 62 75 69 6c 64 2e 65 78 65}  //weight: 3, accuracy: Low
        $x_1_3 = "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command" ascii //weight: 1
        $x_1_4 = "Add-MpPreference -ExclusionPath" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 2 of ($x_1_*))) or
            ((2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Mikey_AS_2147959566_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AS!MTB"
        threat_id = "2147959566"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8d 0d 74 86 01 00 ff 15 ?? ?? ?? ?? 48 8d 15 77 86 01 00 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b f0 48 8d 0d 54 86 01 00 ff 15 ?? ?? ?? ?? 48 8d 15 67 86 01 00 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b e8 48 8d 0d 34 86 01 00 ff 15 ?? ?? ?? ?? 48 8d 15 57 86 01 00 48 8b c8 ff 15}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GXV_2147960282_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GXV!MTB"
        threat_id = "2147960282"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ba 02 16 c2 8e 00 de 1b 93 ?? ?? ?? ?? 30 0f 0b 17 f4 ?? ?? 06 24 e6 bc ?? ?? ?? ?? 09 07 c0 23 d1 fe 83}  //weight: 5, accuracy: Low
        $x_5_2 = {cc 31 62 09 4a 63 22 28 9e ?? ?? ?? ?? 49 ec}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_ABM_2147961636_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.ABM!MTB"
        threat_id = "2147961636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {c1 e8 1f 03 d0 0f be c2 6b c8 ?? 41 8a c0 44 03 c7 2a c1 40 02 c6 41 30 01 4c 03 cf 41 83 f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_PAA_2147962093_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.PAA!MTB"
        threat_id = "2147962093"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 04 24 48 8b 4c 24 20 0f b6 09 33 c8 8b c1 48 8b 4c 24 20 88 01 0f b6 04 24 48 8b 4c 24 20 0f b6 09 2b c8 8b c1 48 8b 4c 24 20 88 01 48 8b 44 24 20 48 ff c0 48 89 44 24 20}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXE_2147962305_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXE!MTB"
        threat_id = "2147962305"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b c1 48 c1 e8 06 83 e0 0f 0f b6 44 04 40 88 05 ?? ?? ?? ?? 8b c1 48 c1 e8 08 83 e0 0f}  //weight: 20, accuracy: Low
        $x_10_2 = "/static/bootstrap.css" ascii //weight: 10
        $x_10_3 = "/assets/jquery-3.6.0.min.js" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_GHT_2147962601_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.GHT!MTB"
        threat_id = "2147962601"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f af c8 8b 85 ?? ?? ?? ?? 33 c1 89 85 ?? ?? ?? ?? 8b 8d ?? ?? ?? ?? 8b 85 ?? ?? ?? ?? 03 c8 89 8d ?? ?? ?? ?? 8b 8d ?? ?? ?? ?? c1 e9 1d 8b 85 ?? ?? ?? ?? c1 e0 03 0b c1 89 85 ?? ?? ?? ?? 8b 8d ?? ?? ?? ?? 8b 85 ?? ?? ?? ?? 33 c8 89 8d ?? ?? ?? ?? 83 ea 01 ?? ?? f3}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AH_2147962859_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AH!MTB"
        threat_id = "2147962859"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 0f b6 c7 32 04 29 88 01 48 8d 49 ?? 48 83 ea ?? 75}  //weight: 30, accuracy: Low
        $x_20_2 = {f3 0f 6f 4c 01 e0 f3 0f 7f 40 d0 0f 57 ce f3 0f 7f 48 e0 48 3b f2 72}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AH_2147962859_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AH!MTB"
        threat_id = "2147962859"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 0f b6 c6 32 04 0b 88 04 0e 45 02 f7 48 ff c1 48 3b cf 72}  //weight: 30, accuracy: High
        $x_20_2 = {0f b6 02 8b c8 c1 e9 ?? c0 e0 ?? 0a c8 88 0a 48 8d 52 ?? 48 83 ef ?? 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AH_2147962859_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AH!MTB"
        threat_id = "2147962859"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 03 c8 48 8b c1 0f be 00 83 f0 ?? 48 8b 0c 24 48 8b 54 24 20 48 03 d1 48 8b ca 88 01 eb}  //weight: 30, accuracy: Low
        $x_20_2 = {48 8d 84 04 48 1f 00 00 b9 ?? 00 00 00 48 6b c9 ?? c6 04 08 ?? b8 ?? 00 00 00 48 6b c0 ?? 48 8d 84 04 48 1f 00 00}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BAI_2147962865_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BAI!MTB"
        threat_id = "2147962865"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {2e 74 65 78 74 00 00 00 7e 4a 11 00 00 10}  //weight: 10, accuracy: High
        $x_10_2 = {2e 72 64 61 74 61 00 00 00 d4 3c 00 00 60 11}  //weight: 10, accuracy: High
        $x_10_3 = {2e 64 61 74 61 00 00 00 c8 cd 06 00 00 40 4e}  //weight: 10, accuracy: High
        $x_10_4 = {2e 76 6d 70 30 00 00 00 ?? ?? ?? 01 00 10 55}  //weight: 10, accuracy: Low
        $x_10_5 = {2e 76 6d 70 31 00 00 00 9c 0a 00 00 00 ?? ?? 01 00 10 00 00 00 10}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXF_2147962890_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXF!MTB"
        threat_id = "2147962890"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "32"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {83 7c 24 44 02 75 1d b9 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 8d 54 24 40 48 8b cb ff 15 ?? ?? ?? ?? 85 c0 75 dc}  //weight: 20, accuracy: Low
        $x_10_2 = "C:\\Users\\Public\\Music\\atl.ini" ascii //weight: 10
        $x_2_3 = "CExecSvc.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AXC_2147963448_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AXC!MTB"
        threat_id = "2147963448"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 4c 04 20 30 0c 03 48 ff c0 48 83 f8 40 72 ef eb 3a}  //weight: 5, accuracy: High
        $x_4_2 = {0f b6 44 0c 20 30 04 0b 48 ff c1 48 3b cf 72 f0}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXG_2147963498_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXG!MTB"
        threat_id = "2147963498"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 83 c7 01 48 63 c8 48 89 c8 48 f7 e3 48 c1 ea 05 48 8d 04 d2 48 c1 e0 02 48 29 c1 0f b6 44 0c ?? 41 88 47 ff 49 39 f7 75}  //weight: 10, accuracy: Low
        $x_2_2 = "schtasks.exe /RUN /TN \"\\Microsoft\\Windows\\DiskCleanup\\SilentCleanup\" /I" ascii //weight: 2
        $x_1_3 = "[-] ShellExecuteEx" ascii //weight: 1
        $x_1_4 = "[+] Running embedded 1.exe" ascii //weight: 1
        $x_1_5 = "[+] Administrator privilege detected" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXI_2147964319_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXI!MTB"
        threat_id = "2147964319"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "This loader has been disabled by admin" ascii //weight: 10
        $x_10_2 = "taskkill /f /im obsidian_services.exe >nul 2>" ascii //weight: 10
        $x_5_3 = "versetweaks_update.bat" ascii //weight: 5
        $x_5_4 = "if exist \"%s\" (timeout /t 2 /nobreak >nul" ascii //weight: 5
        $x_5_5 = "event=re_tools_terminated" ascii //weight: 5
        $x_2_6 = "api.obsidianoptimzer.com" ascii //weight: 2
        $x_2_7 = "ObsidianUpdater/1.0" ascii //weight: 2
        $x_1_8 = "gui\\bin\\avatar_%s.png" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LR_2147964559_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LR!MTB"
        threat_id = "2147964559"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {42 8b 0c 83 b8 05 15 00 00 49 03 c9 0f b6 11 85 d2}  //weight: 15, accuracy: High
        $x_10_2 = {c0 e1 04 48 8b c7 49 f7 e2 41 0a c8 48 c1 ea 03 48 8d 04 d2 49 8b d2 48 2b d0 32 0c 32 41 88 0c 1a 49 ff c2 4d 3b d1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LR_2147964559_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LR!MTB"
        threat_id = "2147964559"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 53 08 85 d2 0f 84 ?? ?? ?? ?? 33 c9 0f 1f 00 0f b6 04 0b 48 ff c1 41 3a 44 08 ff 75 ?? 48 83 f9 06}  //weight: 20, accuracy: Low
        $x_10_2 = {41 0f b7 4f 06 ff c7 48 83 c3 28 3b f9 0f 85 ?? ?? ?? ?? 41 0f b7 5f 14 33 ff 48 83 c3 18 49 03 df 66 85 c9}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LR_2147964559_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LR!MTB"
        threat_id = "2147964559"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "TEMPss_dbg.txt[]" ascii //weight: 2
        $x_3_2 = "PayloadMM1" ascii //weight: 3
        $x_20_3 = {41 89 ca 41 83 e2 1f 46 0f b6 14 14 47 8d 1c d2 47 8d 14 9a 44 02 54 0c e1 41 80 f2 a9 45 0f b6 d2 44 88 54 0c e1 47 8d 1c d2 47 8d 14 9a}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LR_2147964559_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LR!MTB"
        threat_id = "2147964559"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 8b c1 49 f7 e0 48 c1 ea 05 48 8d 04 52 48 c1 e0 04 49 8b d0 48 2b d0 41 0f b6 c0 6b c8 07 80 c1 0d 42 32 0c 12 41 30 0c 28 49 ff c0 4d 3b c7}  //weight: 20, accuracy: High
        $x_10_2 = {bb ff 04 02 00 44 8b d7 49 c1 ea 02 41 83 e2 03 44 8b f3 4c 8d 9e fc 13 08 00 66 0f 1f 44 00 00 ff cb 8b 14 9e 46 8d 04 8d 00 00 00 00 8b c2 c1 e8 05 44 33 c0 41 8b c9 c1 e9 03}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LR_2147964559_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LR!MTB"
        threat_id = "2147964559"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 89 44 24 30 b8 04 00 00 00 48 6b c0 00 c7 44 04 28 c8 2c 01 00 83 7c 24 20 14 74 ?? b8 04 00 00 00 48 6b c0 00 8b 44 04 28 05 5d 03 37 58 b9 04 00 00 00 48 6b c9 00 89 44 0c 28}  //weight: 20, accuracy: Low
        $x_10_2 = {48 89 44 24 70 b8 01 00 00 00 48 6b c0 00 b9 01 00 00 00 48 6b c9 00 48 8b 54 24 70 0f b6 04 02 88 44 0c 50 b8 01 00 00 00 48 6b c0 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LR_2147964559_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LR!MTB"
        threat_id = "2147964559"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 8b 84 24 a0 00 00 00 48 63 40 3c 48 8b 8c 24 c0 09 00 00 48 03 c8 48 8b c1 48 6b 4c 24 70 28 48 8d 84 08 08 01 00 00}  //weight: 10, accuracy: High
        $x_20_2 = {f3 a4 c6 44 24 34 ff c6 44 24 35 25 c6 44 24 36 f2 c6 44 24 37 ff c6 44 24 38 ff c6 44 24 39 ff 48 8b 84 24 90 00 00 00 48 89 84 24 d0 00 00 00 48 8b 44 24 70 48 8d 84 04 d0 00 00 00 48 8b f8 b8 90 00 00 00 b9 08 00 00 00}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LR_2147964559_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LR!MTB"
        threat_id = "2147964559"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4c 8b 85 30 01 00 00 48 8b 8d 38 01 00 00 49 2b c8 48 8b c3 48 f7 e9 48 c1 fa 02 48 8b c2 48 c1 e8 3f 48 03 d0 48 8d 85 78 01 00 00 49 0f 45 c0 80 78 10 00}  //weight: 10, accuracy: High
        $x_1_2 = "\" --restore-last-session --profile-directory=\"" ascii //weight: 1
        $x_2_3 = "\" --no-first-run --no-default-browser-check --load-extension=\"" ascii //weight: 2
        $x_3_4 = "cookies.txt" ascii //weight: 3
        $x_4_5 = "passwords.txt" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LR_2147964559_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LR!MTB"
        threat_id = "2147964559"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "\\*.*\" /s /d >nul 2>nul" ascii //weight: 1
        $x_2_2 = "AV/Social detection: decrypted %zu keys from database" ascii //weight: 2
        $x_3_3 = "AV/Social detection: scan complete, %d processes enumerated, %zu item(s) detected" ascii //weight: 3
        $x_4_4 = "taskkill /f /im" ascii //weight: 4
        $x_5_5 = "Restart_client: ShellExecute failed (%ld), falling back to KillSelfByPid" ascii //weight: 5
        $x_6_6 = "SelfInject: filename=%s resolved to %s (param=%s md5=%s)" ascii //weight: 6
        $x_7_7 = "heartbeat_14e1f.txt" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_WD_2147965129_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.WD!MTB"
        threat_id = "2147965129"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {80 34 11 f9 48 ff c1 48 8b 5d a0 48 8b c3 48 8b 55 98 48 2b c2 48 3b c8 72 e6}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LMM_2147965172_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LMM!MTB"
        threat_id = "2147965172"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 8d 4d ff 44 8b c7 42 8b 14 8b 8b cf 41 c1 e0 02 8b c2 c1 e8 05 44 33 c0 c1 e9 03 8b c2 c1 e0 04 33 c8 8b c5}  //weight: 20, accuracy: High
        $x_10_2 = {41 8b 12 49 03 d1 45 33 c0 8a 02 48 ff c2 41 c1 c8 0e 0f be c0 44 03 c0 8a 02 84 c0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AMTB_2147965349_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey!AMTB"
        threat_id = "2147965349"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "hzjtajjklr.bat" ascii //weight: 2
        $x_2_2 = "Z:\\PROJECTS\\WindowsCodecs\\x64\\Release\\WindowsCodecs.pdb" ascii //weight: 2
        $n_100_3 = "Uninst.exe" ascii //weight: -100
        $n_100_4 = "Uninstaller.exe" ascii //weight: -100
        $n_100_5 = "Uninstal.exe" ascii //weight: -100
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LRB_2147965371_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LRB!MTB"
        threat_id = "2147965371"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 8d 49 0c c0 e1 03 41 0f b6 02 33 c8 88 0a 66 45 03 cb 66 44 89 4c 24 38 4d 03 d3 4c 89 14 24 49 03 d3 48 89 54 24 08}  //weight: 10, accuracy: High
        $x_20_2 = {0f b6 c1 4c 33 c8 42 8d 04 11 41 02 c0 24 3f a8 df 74 ?? 49 8b d1 0f b6 c8 48 d3 c2 4c 33 ca 49 ff c0 41 8a 08 84 c9}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_KKA_2147965899_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.KKA!MTB"
        threat_id = "2147965899"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b c6 66 83 f9 01 66 0f 45 c1 0f b7 c8 0f ?? ?? ?? ?? 30 02 66 ff c1 48 8d 52 01 49 83 e8 01}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LRD_2147965915_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LRD!MTB"
        threat_id = "2147965915"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {62 6c 3d 51 54 75 56 6c 30 50 43 73 65 47 4c 61 66 75 6e 73 5a 50 52 45 30 30 38 2e 74 78 74 27 20 2d 4f 75 74 46 69 6c 65 20 24 65 6e 76 3a 54 45 4d 50 5c ?? ?? ?? ?? ?? ?? ?? ?? 2e 65 78 65}  //weight: 1, accuracy: Low
        $x_2_2 = {53 74 61 72 74 2d 50 72 6f 63 65 73 73 20 2d 46 69 6c 65 50 61 74 68 20 24 65 6e 76 3a 54 45 4d 50 5c ?? ?? ?? ?? ?? ?? ?? ?? 2e 65 78 65 20 2d 57 69 6e 64 6f 77 53 74 79 6c 65 20 48 69 64 64 65 6e 20 7d 22}  //weight: 2, accuracy: Low
        $x_3_3 = "cmd.exe /b /c powershell -WindowStyle Hidden -Command \"$f =" ascii //weight: 3
        $x_4_4 = "Join-Path $env:APPDATA (([System.IO.Path]::GetRandomFileName()) + '.exe')" ascii //weight: 4
        $x_5_5 = "Invoke-WebRequest -Uri $u -OutFile $f" ascii //weight: 5
        $x_6_6 = "fast-ssdeep.node" ascii //weight: 6
        $x_7_7 = "accesskey=UDLOGGERJAOJEO" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MKC_2147966031_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MKC!MTB"
        threat_id = "2147966031"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "CreditCards.txtJ" ascii //weight: 10
        $x_5_2 = "Bookmarks.txtDownloads.txtPasswords.txt" ascii //weight: 5
        $x_3_3 = "Screenshot.pngSystemInfo.txt" ascii //weight: 3
        $x_2_4 = "naccessKeyname.dll" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MKE_2147966200_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MKE!MTB"
        threat_id = "2147966200"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 63 44 24 ?? 8b 4c 24 ?? 8b 54 24 ?? 03 d1 8b ca 48 63 c9 8a 84 04 ?? ?? ?? ?? 88 84 0c ?? ?? 00 00 8b 44 24 ?? ff c0 89 44 24}  //weight: 30, accuracy: Low
        $x_5_2 = ":Payload" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MKF_2147967175_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MKF!MTB"
        threat_id = "2147967175"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 d1 4d 8d 49 01 41 0f b6 09 33 d7 44 69 c2 93 01 00 01 41 8b f8 c1 ef 10 41 33 f8 84 c9}  //weight: 20, accuracy: High
        $x_15_2 = {0f b6 c1 4d 8d 40 01 33 c2 69 c8 93 01 00 01 8b d1 c1 ea 10 33 d1 41 0f b6 08 84 c9}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXJ_2147967179_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXJ!MTB"
        threat_id = "2147967179"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 45 50 48 89 45 78 66 0f 6f 4d 60 f3 0f 6f 05 ?? ?? ?? ?? 0f 57 c8 66 0f 7f 4d 60 66 0f 6f 55 70 f3 0f 6f 05 ?? ?? ?? ?? 0f 57 d0 66 0f 7f 55 70}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXK_2147967546_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXK!MTB"
        threat_id = "2147967546"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {66 42 89 44 2e 10 0f b6 05 ?? ?? ?? ?? 42 88 44 2e 12 42 c6 04 3e 00 c7 44 24 34 01 00 00 00 4d 8b cc 4c 8d 44 24 70 0f b6 54 24 30 48 8d 4d 10}  //weight: 20, accuracy: Low
        $x_10_2 = "[+] Present vtable hooked (0x%p -> 0x%p)" ascii //weight: 10
        $x_5_3 = "[+] Present vtable restored" ascii //weight: 5
        $x_5_4 = "[+] Hook installed. Waiting..." ascii //weight: 5
        $x_5_5 = "] Dummy D3D11 failed: 0x%lX" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_VGX_2147967691_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.VGX!MTB"
        threat_id = "2147967691"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 44 24 44 ff c0 89 44 24 44 8b 05 ?? ?? ?? ?? 39 44 24 44 73 5f 8b 44 24 44 48 8d 0d ?? ?? ?? ?? 0f b6 04 01 89 44 24 4c 33 d2 8b 44 24 44 b9 10 00 00 00 f7 f1 8b c2 8b c0 48 8d 0d ?? ?? ?? ?? 0f b6 04 01 8b 4c 24 4c 33 c8 8b c1 0f b6 4c 24 40 33 c1 8b 4c 24 44 48 8b 54 24 58 88 04 0a 8b 44 24 44 48 8d 0d ?? ?? ?? ?? 0f b6 04 01 88 44 24 40 eb 8b}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AMK_2147968445_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AMK!MTB"
        threat_id = "2147968445"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {b8 c4 26 0c 6f b1 c7 8a 54 24 67 89 44 24 34 88 d0 f6 e1 88 84 24 cf 01 00 00 66 44 8b 44 24 5e 66 41 81 f0 ba 1f 66 44 89 84 24 d2 01 00 00 44 8b 4c 24 34 44 2b 8c 24 ac 01 00 00 44 89 c8 48 81 c4 d8 01 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AMK_2147968445_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AMK!MTB"
        threat_id = "2147968445"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {41 b9 40 00 00 00 4c 8b c6 48 8b d7 49 8b cf ff 15 ?? ?? ?? ?? 85 c0 74 3e 48 c7 44 24 20 00 00 00 00 4c 8b ce 4c 8b 43 08 48 8b d7 49 8b cf ff 15 ?? ?? ?? ?? 48 8d 85 b4 02 00 00 48 89 44 24 20 44 8b 8d b4 02 00 00 4c 8b c6 48 8b d7 49 8b cf}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LRK_2147970064_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LRK!MTB"
        threat_id = "2147970064"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 c1 ee 03 48 8b e9 0f 31 48 c1 e2 20 48 8b cf 48 0b c2 4c 33 f8 0f b6 44 24 20 0f b6 94 24 9f 00 00 00 32 d0 88 54 24 60}  //weight: 20, accuracy: High
        $x_10_2 = {89 84 24 80 01 00 00 0f b6 84 24 c0 00 00 00 0f b6 8c 24 5f 01 00 00 32 c8 88 8c 24 10 01 00 00 48 8b cb 8b 84 24 80 01 00 00 0f b6 84 24 c0 00 00 00 fe c0 88 84 24 c0 00 00 00 0f b6 84 24 b7 00 00 00 34 27}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LRK_2147970064_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LRK!MTB"
        threat_id = "2147970064"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "YOU ARE WELCOME, YOUR COMPUTER IS DONE FOR. GOODBYE." ascii //weight: 7
        $x_2_2 = "notepad.exe" ascii //weight: 2
        $x_3_3 = "\\*.exe" ascii //weight: 3
        $x_4_4 = "Warning" ascii //weight: 4
        $x_5_5 = "Failed to request administrator privileges." ascii //weight: 5
        $x_6_6 = "Infections may be limited." ascii //weight: 6
        $x_1_7 = "Failed to read own executable." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AHD_2147970209_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AHD!MTB"
        threat_id = "2147970209"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {45 0f 43 e6 45 0f b7 33 45 0f b6 ec 45 31 cd 45 69 cd ?? ?? ?? ?? 66 45 85}  //weight: 30, accuracy: Low
        $x_20_2 = {45 01 e5 45 31 d6 01 cb 41 c1 c6 ?? 41 31 d8 44 01 f5 41 c1 c0 ?? 41 31 ef}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AHA_2147970288_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AHA!MTB"
        threat_id = "2147970288"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b d0 4d 8d 40 ?? c1 e2 ?? 33 d0 0f b6 c1 41 0f b6 08 03 c2 84 c9 75}  //weight: 30, accuracy: Low
        $x_20_2 = {45 33 c9 42 8b 74 18 ?? 4d 03 d3 42 8b 6c 18 ?? 49 03 f3 42 8b 5c 18 ?? 49 03 eb 85 db 74}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AMZ_2147970486_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AMZ!MTB"
        threat_id = "2147970486"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f3 0f 6f 0c 02 48 8d 40 ?? 0f 57 c2 0f 57 ca f3 0f 7f 40 ?? f3 0f 6f 44 02 ?? f3 0f 7f 48 ?? 0f 57 c2 f3 0f 6f 4c 02 ?? f3 0f 7f 40 ?? 0f 57 ca f3 0f 7f 48 ?? 49 3b c8 75}  //weight: 5, accuracy: Low
        $x_5_2 = {41 0f b6 c9 42 32 0c 18 88 08 48 8d 40 01 48 83 ea 01 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_MKG_2147971190_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.MKG!MTB"
        threat_id = "2147971190"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {45 69 c0 6d 4e c6 41 b8 4f ec c4 4e 41 81 c0 39 30 00 00 41 8b c8 c1 e9 10 f7 e1 c1 ea 04 6b c2 34 2b c8 42 0f b6 04 11 88 44 3c 68 48 ff c7 49 3b f9}  //weight: 20, accuracy: High
        $x_15_2 = {40 32 79 f5 83 e2 03 40 32 71 f6 03 c2 44 8b f0 88 59 03 41 c1 fe 02 83 e0 03 45 0f b6 e0 44 0f b6 cb 44 88 41 04 44 0f b6 d7 40 88 79 05 44 0f b6 de 40 88 71 06 3b c2}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SPR_2147971431_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SPR!MTB"
        threat_id = "2147971431"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 4c 24 70 48 83 c2 10 41 b9 ?? ?? ?? ?? 4c 89 6c 24 20 ff 15 ?? ?? ?? ?? 42 8b 44 27 28 48 8d 55 00 48 03 44 24 58}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_LRI_2147972421_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.LRI!MTB"
        threat_id = "2147972421"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 4c 24 30 48 8d 40 01 0f b6 54 24 67 32 d1 41 0f b6 cb 41 32 4c 02 ff 88 48 ff 88 54 24 4c 0f b6 4c 24 4c fe c1 88 4c 24 30 49 83 e8 01}  //weight: 20, accuracy: High
        $x_10_2 = {88 8c 24 8f 00 00 00 c7 84 24 e0 02 00 00 31 55 a4 30 8b 94 24 e0 02 00 00 8b 8c 24 e0 02 00 00 c1 e1 05 c1 ea 1b 0b ca 49 8b d6 89 8c 24 e0 02 00 00 8b 8c 24 e0 02 00 00 81 f1 77 f3 c0 cd 89 8c 24 e0 02 00 00 8b 84 24 e0 02 00 00 0f b6 44 24 68 fe c0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SNO_2147973579_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SNO!MTB"
        threat_id = "2147973579"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 04 24 48 8d 52 01 0f b6 4c 24 24 80 e9 1a 32 c8 41 0f b6 c1 32 44 1a ff 88 42 ff 88 0c 24 0f b6 04 24 fe c0 88 04 24 49 83 e8 01 75 d1 0f b6 84 24 af 00 00 00 48 f7 d7 34 f1 48 c1 cd 3f 48 2b fd 49 c1 ce 2b 88 84 24 af 00 00 00 48 b9 62 f9 db bb f4 45 45 1c 41 c6 04 32 00 49 8d 04 3e 49 03 c7 48 3b c1 74 0d}  //weight: 2, accuracy: High
        $x_2_2 = {88 84 0c 40 03 00 00 b8 01 00 00 00 48 6b c0 00 8a 84 04 b0 0a 00 00 fe c0 b9 01 00 00 00 48 6b c9 00 88 84 0c b0 0a 00 00 c6 84 24 88 00 00 00 e3 c6 84 24 89 00 00 00 ff}  //weight: 2, accuracy: High
        $x_1_3 = "CallNtPowerInformation" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_PAHX_2147973597_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.PAHX!MTB"
        threat_id = "2147973597"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 04 24 ff c0 89 04 24 8b 44 24 30 39 04 24 7d 1e 48 63 04 24 48 8b 4c 24 28 0f b6 04 01 83 f0 37 48 63 0c 24 48 8b 54 24 20 88 04 0a}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXL_2147973761_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXL!MTB"
        threat_id = "2147973761"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "65"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "\\SystemBin\\rat_debug.log" ascii //weight: 30
        $x_20_2 = "rat.dr4k-vault.workers.dev" ascii //weight: 20
        $x_10_3 = "X-Stealer-Upload: true" ascii //weight: 10
        $x_5_4 = "inforstealer" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXM_2147974234_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXM!MTB"
        threat_id = "2147974234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "54"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "anac2stealer" ascii //weight: 20
        $x_15_2 = "History ] Stealer" ascii //weight: 15
        $x_10_3 = "tmp_search.dat" ascii //weight: 10
        $x_5_4 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 5
        $x_3_5 = "Passwords.txt" ascii //weight: 3
        $x_1_6 = "\\discord\\Local Storage\\leveldb\\" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_SXO_2147975796_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.SXO!MTB"
        threat_id = "2147975796"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 03 d5 48 8d 04 96 42 8b 0c 00 49 03 c8 41 bb ?? ?? ?? ?? 8a 01 84 c0 74 23 48 ff c1 0f b6 c0 41 33 c3 44 69 d8 43 01 00 00 8a 01 84 c0 75 ea}  //weight: 30, accuracy: Low
        $x_10_2 = {48 8b 45 00 48 89 45 ?? 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 45 00 48 8b 45 00 48 89 45 [0-4] 48 8d 0d ?? ?? ?? ?? f3 0f 6f 8c 08 ?? ?? ?? ?? f3 0f 6f 44 05 ?? 0f 57 c8 f3 0f 7f 4c 05 ?? 48 83 c0 10 48 83 f8 20 7c de}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BA_2147977106_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BA!MTB"
        threat_id = "2147977106"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "after all hooks" ascii //weight: 1
        $x_1_2 = "\\.stealth_hwid_seed" ascii //weight: 1
        $x_1_3 = "ipconfig /" ascii //weight: 1
        $x_1_4 = "cmd /c ping localhost -n 2 > nul & del /f /q" ascii //weight: 1
        $x_1_5 = "Unknown exception during inject" ascii //weight: 1
        $x_1_6 = "Downloaded, injecting..." ascii //weight: 1
        $x_1_7 = "Injecting... (PID: %d)" ascii //weight: 1
        $x_1_8 = "Inject OK!" ascii //weight: 1
        $x_1_9 = "Both spoofed! Click INJECT" ascii //weight: 1
        $x_1_10 = "\\company_hook_trace.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_A_2147978309_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.A!MTB"
        threat_id = "2147978309"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 8b c8 49 8b c3 48 d3 e8 49 83 e8 04 83 e0 0f 8a 04 18 88 02 48 ff c2 49 83 e9 01 75 e2}  //weight: 10, accuracy: High
        $x_3_2 = {48 8b d7 48 8b cb ff 15 ?? ?? ?? ?? 4c 8d 8c ?? ?? ?? ?? 00 48 c7 44 ?? ?? 00 00 00 00 41 b8 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8b cb ff 15}  //weight: 3, accuracy: Low
        $x_2_3 = {48 63 4f 3c 48 03 cf 81 39 50 45 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_A_2147978309_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.A!MTB"
        threat_id = "2147978309"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "mode=PAYLOAD-helper (skip, helper calls RunPayload)" ascii //weight: 30
        $x_20_2 = "SC: exec begin mem=%p" ascii //weight: 20
        $x_10_3 = "Persist HKCU: %s r=%d" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AL_2147978438_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AL!MTB"
        threat_id = "2147978438"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 32 04 01 45 88 01 49 ff c1 49 83 eb 01 75}  //weight: 5, accuracy: High
        $x_5_2 = {42 8a 04 02 41 88 00 49 ff c0 48 83 e9 01}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AA_2147980152_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AA!MTB"
        threat_id = "2147980152"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {49 8d 0c 18 0f b6 c2 42 32 04 09 88 01 41 02 d0 80 e2 ?? 49 ff c0 49 83 f8}  //weight: 11, accuracy: Low
        $x_9_2 = {43 8d 0c 08 02 d1 80 e2 ?? 0f b6 c2 43 32 44 03 fe 41 88 40 ff fe c2 02 d1 80 e2 ?? 0f b6 c2 43 32 04 02 41 88 00}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_B_2147982652_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.B!MTB"
        threat_id = "2147982652"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b f2 0f b6 4f ?? c1 e1 ?? 0b c8 0f b6 47 ?? c1 e1 ?? 0b c8 0f b6 47 ?? c1 e1 ?? 0b c8 81 f9 00 ?? 00 00 0f 43 f1}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_B_2147982652_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.B!MTB"
        threat_id = "2147982652"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b7 04 41 83 f0 33 48 63 0c 24 48 8b 54 24 08 48 03 d1 48 8b ca 48 8b 54 24 20 66 89 04 4a}  //weight: 20, accuracy: High
        $x_10_2 = {4c 8b c1 48 8b 54 24 ?? 48 8b c8 ff 15 ?? ?? ?? ?? ff 54 24 ?? 41 b8 00 80 00 00 33 d2 48 8b 4c 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AY_2147983904_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AY!MTB"
        threat_id = "2147983904"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {49 8b c9 48 c1 e9 0c 49 33 c9 48 8b d1 48 c1 e2 19 48 33 d1 4c 8b c2 49 c1 e8 1b 4c 33 c2 49 8b c8 4c 0f af c3 48 c1 e9 38 41 30 0c 03 4d 8d 48 01 4c 03 c8 48 ff c0 49 3b c2}  //weight: 4, accuracy: High
        $x_10_2 = {41 0f b6 ca 41 0f b7 c2 80 e1 03 4d 8d 49 02 c0 e1 03 ba ?? ?? ?? ?? d3 ea 49 ff c2 66 43 33 54 0b fe 6b c8 11 66 03 cb 66 33 d1 66 41 89 51 fe 4d 3b d0 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_BV_2147984494_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.BV!MTB"
        threat_id = "2147984494"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a 06 32 04 39 88 06 48 ff c6 48 ff 4d ?? 48 ff c1 48 3b 4d ?? 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mikey_AZ_2147985454_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mikey.AZ!MTB"
        threat_id = "2147985454"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {41 0f be c1 41 ff c1 6b c8 07 80 c1 5a 42 32 0c 02 88 0a 48 ff c2 45 3b cb}  //weight: 10, accuracy: High
        $x_5_2 = {8d 04 1e 03 f7 8b c8 42 8a 04 20 41 32 00 4c 03 c7 42 88 04 29 3b f2 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

