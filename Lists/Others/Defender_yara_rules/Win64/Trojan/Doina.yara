rule Trojan_Win64_Doina_ND_2147900480_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.ND!MTB"
        threat_id = "2147900480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {78 0f 3b 35 60 af 02 00 73 07 b8 ?? ?? ?? ?? eb 02 33 c0 85 c0 75 33 41 c6 41 38 ?? 41 83 61 34}  //weight: 5, accuracy: Low
        $x_1_2 = "DeleteFileW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_CCHI_2147902002_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.CCHI!MTB"
        threat_id = "2147902002"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/output" ascii //weight: 1
        $x_1_2 = "/Login Data" ascii //weight: 1
        $x_1_3 = "/History" ascii //weight: 1
        $x_1_4 = "/Web Data" ascii //weight: 1
        $x_1_5 = "/network/cookies" ascii //weight: 1
        $x_1_6 = "/logindata" ascii //weight: 1
        $x_1_7 = "/webdata" ascii //weight: 1
        $x_1_8 = "/cookie" ascii //weight: 1
        $x_1_9 = "/session" ascii //weight: 1
        $x_1_10 = "/log" ascii //weight: 1
        $x_1_11 = "/autofill" ascii //weight: 1
        $x_1_12 = "chat_id" ascii //weight: 1
        $x_1_13 = "/sendDocument" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_CH_2147903155_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.CH!MTB"
        threat_id = "2147903155"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Users\\Public\\winRes\\qr.bmp" wide //weight: 2
        $x_1_2 = "185.216.68.72" wide //weight: 1
        $x_1_3 = "185.246.90.200" wide //weight: 1
        $x_1_4 = "files/test.exe" wide //weight: 1
        $x_1_5 = "Public\\Videos\\winRes\\aaa.exe" wide //weight: 1
        $x_1_6 = "YOU HAVE BEEN BETRAYED!" wide //weight: 1
        $x_1_7 = "your criminal activities are linked to your real identity!" wide //weight: 1
        $x_1_8 = "Thats why we have compromised your device and" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((5 of ($x_1_*))) or
            ((1 of ($x_2_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Doina_A_2147918464_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.A!MTB"
        threat_id = "2147918464"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {15 82 95 d2 02 74 24 58 8b c3 aa 19 4f f5 26 b5 19 a0 0f f1 0d 6e 9d f3 0d c8 15 f0 0d c9 f0 0d ca b0 0b cb 55 c6 54 40 cc b0 0a cd 70 0e ce 70 0c cf 55 70 0e d0 30 09 d1 b0 0c d2 f0 09 d3 55 30 01 d4 70 0e d5 b0 02 d6 b0 00 d7 55 70 01 d8 30 00 d9 30 02 da 70 0b db 55 b0 03 dc 70 0e dd b0 00 de f0 02 df 55}  //weight: 1, accuracy: High
        $x_1_2 = {40 9c 55 00 e5 9d c0 02 9e 80 76 9f 80 72 a0 05 60 02 a1 00 6f a2 6f c6 40 a3 00 67 c6 40 a4 49 c6 40 a5 00 6e c6 40 a6 64 c6 40 a7 15 e0 03 a8 60 07 a9 e0 05 aa 63 c6 04 40 ab 60 07 ac 50 c6 40 ad 15 60 06 ae e0 02 af e0 00 b0 6d c6 00 40 b1 57 44 88 60 b2 c6 00 40 88 75 c6 40 89 73 c6 54 40 8a e0 05 8b e0 03 8c 80 79 8d 00 32 c6 40 8e 2e c6 40 8f 25 e0 09 90 e0 0c 91 6c 60 05 92 ff 88 15 11 41 61 65 54 24 40 a2 5f 0a 1b a0 01 41 c0 62 64 44 89 a4 04 24 b8 e0 17 48}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_A_2147918464_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.A!MTB"
        threat_id = "2147918464"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "[*] bundle: %zu bytes, %d creds, %d cookies, %d wifi" ascii //weight: 40
        $x_30_2 = "[*] persisted -> %ls" ascii //weight: 30
        $x_20_3 = "[*] %s: %zu logins, %zu cookies" ascii //weight: 20
        $x_10_4 = "] exfil failed" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_ALP_2147921729_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.ALP!MTB"
        threat_id = "2147921729"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 03 c2 33 c8 8d 04 32 33 c8 44 2b e9 41 8b cd 41 8b c5 c1 e9 05 c1 e0 04 41 03 c9 41 03 c7 33 c8 42 8d 04 2a 81 c2 47 86 c8 61 33 c8 2b f1 41 ff c8 75 bf}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_SPDG_2147935586_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.SPDG!MTB"
        threat_id = "2147935586"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = "http://113.105.224.81:8088/google.htm" ascii //weight: 3
        $x_1_2 = {63 6d 64 20 2f 63 20 74 61 73 6b 6c 69 73 74 ?? 64 61 74 61 2e 74 78 74}  //weight: 1, accuracy: Low
        $x_2_3 = "wireshark" ascii //weight: 2
        $x_1_4 = "GameTroyHorseDetect" ascii //weight: 1
        $x_2_5 = "WinNetCap" ascii //weight: 2
        $x_2_6 = "SpyNet" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_ARA_2147949562_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.ARA!MTB"
        threat_id = "2147949562"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 09 33 c8 8b c1 48 8b 4c 24 38 48 8b 94 24 60 01 00 00 48 03 d1 48 8b ca 88 01 e9 1a ff ff ff}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_MCG_2147951785_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.MCG!MTB"
        threat_id = "2147951785"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {61 73 64 67 6e 72 74 72 74 67 00 63 76 62 63 76 62 00 64 66 67 64 65 79 65 72 74 79 00 68 6a 6b 74 79 6a 66 67}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_ARAX_2147954939_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.ARAX!MTB"
        threat_id = "2147954939"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b 45 fc 48 98 48 8d 15 ?? ?? ?? ?? 0f b6 04 10 83 f0 23 89 c1 8b 45 fc 48 98 48 8d 15 ?? ?? ?? ?? 88 0c 10 83 45 fc 01 8b 45 fc 83 f8 0c 76 d0}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_AHB_2147955159_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.AHB!MTB"
        threat_id = "2147955159"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "80"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 4c 24 2c 8d 04 95 00 00 00 00 31 d0 83 c2 ?? 01 c8 89 44 24 2c 81 fa}  //weight: 30, accuracy: Low
        $x_30_2 = {31 c8 83 c1 ?? 44 01 c0 89 44 24 2c 8b 44 24 2c 44 8b 44 24 2c c1 f8 ?? 01 d0 83 c2 ?? 44 31 c0 89 44 24 2c}  //weight: 30, accuracy: Low
        $x_50_3 = "JABmACAAPQAgACIAJABlAG4AdgA6AHQAZQBtAHAAXAB1AHAAZABhAHQAZQAuAGUAeABlACIAOwA" ascii //weight: 50
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_50_*) and 1 of ($x_30_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Doina_SX_2147957612_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.SX!MTB"
        threat_id = "2147957612"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "cmd.exe /C ping 127.0.0.1 -n 2 > nul & del \"%s\"" ascii //weight: 2
        $x_2_2 = "SELECT * FROM AntiVirusProduct" ascii //weight: 2
        $x_1_3 = "\\Google\\Chrome\\User Data\\Default\\History" ascii //weight: 1
        $x_1_4 = "History.txt" ascii //weight: 1
        $x_1_5 = "Downloads.txt" ascii //weight: 1
        $x_1_6 = "SELECT tab_url FROM downloads" ascii //weight: 1
        $x_1_7 = "\\Telegram Desktop\\Telegram.exe" ascii //weight: 1
        $x_1_8 = "data.php" ascii //weight: 1
        $x_1_9 = "Info.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_AHD_2147957673_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.AHD!MTB"
        threat_id = "2147957673"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "persist: runkey HKCU open failed err=" ascii //weight: 30
        $x_20_2 = "persist: startup folder copy ok=" ascii //weight: 20
        $x_10_3 = "persist: WMI subscription created" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_AHD_2147957673_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.AHD!MTB"
        threat_id = "2147957673"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "130"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4c 2b c1 66 90 0f b7 02 48 8d 52 ?? 66 41 89 44 10 fe 66 85 c0 75 ?? 48 8d 8c 24 80 04 00 00 48 83 e9}  //weight: 30, accuracy: Low
        $x_50_2 = "RXS_RAHUgtL4wFDMHMxxc" ascii //weight: 50
        $x_40_3 = "Brave_Phantom" ascii //weight: 40
        $x_10_4 = "\\Comodo\\Dragon\\User Data\\Local State" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_SXA_2147959003_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.SXA!MTB"
        threat_id = "2147959003"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "32"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {4c 8b 06 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 49 01 c0 4c 89 c0 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 31 c8 49 f7 e0 48 31 c2 48 c1 ea ?? 48 8d 4a 04 4c 89 06 31 d2 e8 ?? ?? ?? ?? 48 8b 85 b0 07 00 00 89 c1 83 e1}  //weight: 20, accuracy: Low
        $x_10_2 = {81 f1 43 4d 00 00 0f b6 40 02 83 f0 44 66 09 c8 0f 85 ?? ?? ?? ?? 49 8d 4d 01 48 39 d9 0f 83 ?? ?? ?? ?? 48 c1 e1 04 48 8d 04 0e 48 8b 3c 0e 4c 8b 64 0e 08 48 8d 14 0e 48 83 c2 10 49 c1 e0 04 49 83 c0 e0}  //weight: 10, accuracy: Low
        $x_1_3 = "cmd.exe\\\\.\\NULPATH" ascii //weight: 1
        $x_1_4 = "SetSuspendStateshutdown /r /t 0shutdown /s /t" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_PGAK_2147964827_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.PGAK!MTB"
        threat_id = "2147964827"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "powershell.exe -windowstyle Hidden -command \"%s\"" ascii //weight: 1
        $x_1_2 = ":\\Pro'+'gramData\\Micr'+'osoft\\" ascii //weight: 1
        $x_1_3 = "Set-Item Variable:4 'Net.WebClient'" ascii //weight: 1
        $x_1_4 = "Item Variable:/dT).Value|Member)|Where-Object{$_.Name-like'*nl*g'}).Name" ascii //weight: 1
        $x_1_5 = {49 74 65 6d 20 56 61 72 69 61 62 6c 65 3a 2f 64 54 29 2e 56 61 6c 75 65 2e 28 28 4c 53 20 56 61 72 69 61 62 6c 65 3a [0-3] 29 2e 56 61 6c 75 65 29 2e 49 6e 76 6f 6b 65 28 28 56 61 72 69 61 62 6c 65 20 [0-5] 20 2d 56 61 6c 75 65 4f 29 29 7c 49 45 58}  //weight: 1, accuracy: Low
        $x_1_6 = {47 65 74 2d 56 61 72 69 61 62 6c 65 20 45 2a 78 74 29 2e 56 61 6c 75 65 7c 4d 65 6d 62 65 72 29 5b [0-2] 5d 2e 4e 61 6d 65 29 7c 4d 65 6d 62 65 72 7c 57 68 65 72 65 2d 4f 62 6a 65 63 74 7b 24 5f 2e 4e 61 6d 65 2d 6c 69 6b 65 27 2a 43 6f 6d 2a 65 27}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_KK_2147965900_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.KK!MTB"
        threat_id = "2147965900"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {42 0f b6 4c 05 30 b8 4f ec c4 4e f7 e9 c1 fa 03 8b c2 c1 e8 1f 03 d0 6b d2 1a 2b ca 80 c1 61 42 88 4c 05 38 4c 03 c6 49 83 f8 05}  //weight: 20, accuracy: High
        $x_10_2 = {41 8a 04 0e 40 32 c5 88 01 48 ff c1 48 ff ca}  //weight: 10, accuracy: High
        $x_5_3 = {8a 04 16 41 32 c6 88 02 48 ff c2 49 ff c8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_PAHZ_2147967945_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.PAHZ!MTB"
        threat_id = "2147967945"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {40 22 c7 f6 d8 8b 44 24 ?? 1b c9 d1 e8 81 e1 20 83 b8 ed 33 c1 89 44 24 ?? 8b 4c 24 ?? 8b 44 24 ?? 03 c8 89 4c 24 ?? 2b d7 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_AHA_2147971057_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.AHA!MTB"
        threat_id = "2147971057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Global\\ChromeElf_" ascii //weight: 30
        $x_20_2 = "Global\\ChromeElf_74F03340ADC1DD409A04684AED16814" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_AHA_2147971057_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.AHA!MTB"
        threat_id = "2147971057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "MOD_DESTRUCTION:|SPLIT|True" ascii //weight: 30
        $x_20_2 = "MOD_PERSISTENCE:" ascii //weight: 20
        $x_10_3 = "MOD_HANDSHAKE_NAME_USER|SPLIT|" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_PAHP_2147971126_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.PAHP!MTB"
        threat_id = "2147971126"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 14 01 83 f2 5a 88 14 03 48 83 c0 01 48 3d ?? ?? ?? ?? 75}  //weight: 5, accuracy: Low
        $x_2_2 = ".bat" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_AHC_2147973725_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.AHC!MTB"
        threat_id = "2147973725"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[*] Decrypting all browser data..." ascii //weight: 30
        $x_20_2 = "all_browsers_data.zip" ascii //weight: 20
        $x_10_3 = "[-] No browser data extracted from any profile" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_LR_2147976091_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.LR!MTB"
        threat_id = "2147976091"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8a cb 83 c3 01 02 4e 26 30 0f 48 83 c7 01 83 fb 15 7c ?? b0 01}  //weight: 20, accuracy: Low
        $x_10_2 = "http://%s/xd.php" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_LR_2147976091_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.LR!MTB"
        threat_id = "2147976091"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 0f be c1 49 8b d1 6b c8 70 80 c1 07 02 cb 43 32 4c 19 01 43 88 0c 01 49 ff c1 48 8d 4a 02 49 3b ca}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 0b 48 ff c3 41 c1 ca 0d 44 03 d1 80 3b 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_LR_2147976091_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.LR!MTB"
        threat_id = "2147976091"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+] Downloading ..." ascii //weight: 1
        $x_2_2 = "empty download pathresumed@[+]  download success (sent  of  bytes, start )" ascii //weight: 2
        $x_3_3 = "[+] screenshot xb)" ascii //weight: 3
        $x_4_4 = "[+] injected  input events" ascii //weight: 4
        $x_5_5 = "[+] Sensitive search finished" ascii //weight: 5
        $x_6_6 = "inline-bin: CreateThread failed[+] Shellcode executed" ascii //weight: 6
        $x_7_7 = "inject: CreateRemoteThread failed[+] Injected  into pid " ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_AA_2147977618_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.AA!MTB"
        threat_id = "2147977618"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {0f b6 c9 0f b6 4c 0c ?? 41 30 08 49 83 c0 ?? 4d 39 c2 75}  //weight: 12, accuracy: Low
        $x_2_2 = {41 0f b6 0c 02 30 0c 02 48 83 c0 ?? 49 39 c3 77}  //weight: 2, accuracy: Low
        $x_6_3 = {89 c1 83 c0 ?? 83 e1 07 0f b6 4c 0c 48 41 8d 4c 08 a5 41 83 c0 ?? 30 0a 48 83 c2}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_SA_2147977621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.SA!MTB"
        threat_id = "2147977621"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "C:\\INTERNAL\\REMOTE.EXE" ascii //weight: 1
        $x_1_2 = "kg.cwisuz.com" ascii //weight: 1
        $x_1_3 = "/data/service/v2" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_MK_2147981370_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.MK!MTB"
        threat_id = "2147981370"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Worm: no /24 subnet found" ascii //weight: 10
        $x_5_2 = "Worm: sweep complete" ascii //weight: 5
        $x_3_3 = "ETW patched (EtwEventWrite blinded)" ascii //weight: 3
        $x_2_4 = "SMB worm started" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Doina_MK_2147981370_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.MK!MTB"
        threat_id = "2147981370"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Global\\NXC2_MIGRATE_RL" ascii //weight: 10
        $x_10_2 = "\"%s\" --nx-parent-pid=%u --nx-staging=\"%s\" --nx-install=\"%s\" --nx-del-old=\"%s\"" ascii //weight: 10
        $x_10_3 = "forceuac" ascii //weight: 10
        $x_10_4 = "injectdav" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_Win64_Doina_ARAD_2147984226_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Doina.ARAD!MTB"
        threat_id = "2147984226"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {74 09 80 34 03 aa 48 ff c0 eb f2}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

