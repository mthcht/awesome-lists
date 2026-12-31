rule Trojan_Win64_Yogi_NY_2147973372_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.NY!MTB"
        threat_id = "2147973372"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 44 24 10 48 8b 5c 24 18 48 89 e2 e8 ?? ?? ?? ?? 48 89 31 48 8b 66 38 48 83 ec 10 48 83 e4 f0 48 89 7c 24 08 48 8b 7f 08 48 29 d7 48 89 3c 24 e8 ?? ?? ?? ?? 48 8b 0d 9e 3d 5d 00 65 48 8b 09 48 8b 7c 24 08 48 8b 77 08 48 2b 34 24 48 89 39 48 89 f4 89 44 24 20}  //weight: 2, accuracy: Low
        $x_2_2 = {48 89 54 24 20 88 44 24 1f 48 8b 05 63 a5 5c 00 48 89 04 24 48 8d 82 20 05 00 00 48 89 44 24 08 e8 ?? ?? ?? ?? 45 0f 57 ff 4c 8b 35 03 02 61 00 65 4d 8b 36 4d 8b 36 0f b6 44 24 1f 84 c0}  //weight: 2, accuracy: Low
        $x_1_3 = "NewCBCDecrypter" ascii //weight: 1
        $x_1_4 = "formatBase10" ascii //weight: 1
        $x_1_5 = "stringremoveexec: hangupkilledlistensocket" ascii //weight: 1
        $x_1_6 = "//fakecorp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_GVA_2147976307_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.GVA!MTB"
        threat_id = "2147976307"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.amtppol" ascii //weight: 1
        $x_1_2 = "main..inittask" ascii //weight: 1
        $x_1_3 = "main.Ncfsxqiifgcfbdy" ascii //weight: 1
        $x_1_4 = "main.jdzyznjfpka" ascii //weight: 1
        $x_1_5 = "main.pfdviozmtpnsvegtsw" ascii //weight: 1
        $x_1_6 = "main.(*TIOAS).zbadbpulk" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_SI_2147976750_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.SI!MTB"
        threat_id = "2147976750"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {ff 15 7d d5 00 00 be 01 00 00 00 48 8d 0d b9 4d 01 00 44 8b c6 89 05 d0 92 01 00 33 d2 ff 15 78 d5 00 00 48 89 05 b9 92 01 00 48 85 c0 0f 84 8b 01 00 00 8b 15 b2 92 01 00 48 8d 88 00 10 00 00 4c 8d 4c 24 48 48 89 0d a7 92 01 00 41 b8 08 00 00 00 89 7c 24 48 ff 15 c7 d4 00 00}  //weight: 3, accuracy: High
        $x_3_2 = {0f 10 05 0f 4e 01 00 0f b7 05 20 4e 01 00 45 33 c9 48 89 7c 24 30 45 33 c0 0f 11 01 ba 00 00 00 80 89 7c 24 28 f2 0f 10 05 f9 4d 01 00}  //weight: 3, accuracy: High
        $x_1_3 = "colorui.dll" ascii //weight: 1
        $x_1_4 = "LaunchColorCpl" ascii //weight: 1
        $x_1_5 = "CreateToolhelp32Snapshot" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_AB_2147977126_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.AB!MTB"
        threat_id = "2147977126"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {69 c0 6d 4e c6 41 41 03 c0 8b c8 c1 e9 10 32 4c 14 58 88 4c 14 30 48 ff c2 48 83 fa 0d 72 e1}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_AC_2147977127_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.AC!MTB"
        threat_id = "2147977127"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {8a 14 1f 8a 4d f0 32 c8 32 ca 88 0c 1f 0f b6 ca 8a 54 1f 01 03 c1 8b c8 c1 e9 08 32 4d ec 32 ca 88 4c 1f 01 0f b6 ca 8a 54 1f 02 03 c1 8b c8 c1 e9 10 32 4d e8 32 ca 88 4c 1f 02 0f b6 ca 8a 54 1f 03 03 c1 8b c8 c1 e9 18 32 4d e4 32 ca 88 4c 1f 03 83 c7 04 0f b6 ca 03 c1 83 ee 01 75 a1}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_AC_2147977127_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.AC!MTB"
        threat_id = "2147977127"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {ff 15 54 2f 00 00 8d 8e b8 0b 00 00 2b c8 85 c9 0f 8e db 01 00 00 4c 8d 45 c8 48 83 7d e0 07 4c 0f 47 45 c8 33 d2 b9 1f 00 0f 00 ff 15 31 2f 00 00 48 8b f8 48 85 c0 75 14 8b cb ff 15 f9 2e 00 00 81 fb c8 00 00 00 73 b7 03 db eb b3}  //weight: 6, accuracy: High
        $x_1_2 = "DecryptData" wide //weight: 1
        $x_1_3 = "PdfExt" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_A_2147977949_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.A!MTB"
        threat_id = "2147977949"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {c7 45 c7 48 8b 44 24 be 0e 00 00 00 c7 45 cb 30 c7 00 00 c7 45 cf 00 00 00 31 66 c7 45 d3 c0 c3}  //weight: 6, accuracy: High
        $x_4_2 = {4e 8d 04 10 0f be c8 6b d1 11 48 ff c0 41 02 d1 42 32 14 03 41 88 10 49 3b c3 72 e4}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_A_2147977949_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.A!MTB"
        threat_id = "2147977949"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 8b d6 41 bf ?? ?? 00 00 69 c0 ?? ?? ?? ?? 41 03 c7 8b c8 c1 e9 ?? 32 4c 14 30 88 4c 15 88 48 ff c2 48 83 fa ?? 72}  //weight: 30, accuracy: Low
        $x_20_2 = {c7 44 24 3c cc 00 e1 00 c7 44 24 40 28 00 2e 00 c7 44 24 44 f8 00 c4 00}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_ARA_2147978982_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.ARA!MTB"
        threat_id = "2147978982"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {49 8b 06 88 14 30 48 ff c6 49 3b f4 72 89}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_ARA_2147978982_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.ARA!MTB"
        threat_id = "2147978982"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Kernel base leaks" ascii //weight: 2
        $x_2_2 = "--print-timings" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_B_2147979312_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.B!MTB"
        threat_id = "2147979312"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 44 24 68 5b 57 45 61 c7 44 24 6c 47 42 42 5d c7 44 24 70 40 46 7f 53 66 c7 44 24 74 5b 5c}  //weight: 20, accuracy: High
        $x_10_2 = {8a 44 0c 50 34 32 88 44 0c 60 48 ff c1 48 83 f9 0c 72 ed 48 8d 54 24 60 40 88 74 24 6c 48 8d 4d a0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_B_2147979312_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.B!MTB"
        threat_id = "2147979312"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {c6 44 24 64 4b c6 44 24 65 17 c6 44 24 66 e3 c6 44 24 67 29 0f b6 54 24 64 44 0f b6 44 24 65 0f b6 4c 24 66 0f b6 44 24 67 44 31 c2 31 ca 4a 8d 0c 33 31 c2 4c 89 f0 0f 1f 80 00 00 00 00 30 10 48 83 c0 ?? 48 39 c8 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_C_2147980022_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.C!MTB"
        threat_id = "2147980022"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {b8 44 50 41 50 33 45 c0 0f b6 4d c4 83 f1 49 09 c1 0f 84 f3 01 00 00}  //weight: 15, accuracy: High
        $x_10_2 = {45 31 c9 ff 15 ?? ?? ?? ?? 48 83 f8 ff 74 36 48 89 c6 c7 45 c0 00 00 00 00 48 c7 44 24 20 00 00 00 00 48 8d 95 f0 23 00 00 4c 8d 4d c0 48 89 c1 41 b8 72 00 00 00 ff 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_AA_2147980320_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.AA!MTB"
        threat_id = "2147980320"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {8b 44 24 18 05 ?? ?? ?? ?? 0f b6 00 0f b6 c0 01 44 24 1c 83 44 24 18}  //weight: 15, accuracy: Low
        $x_5_2 = {8b 04 24 8d 50 ?? 89 14 24 8b 54 24 0c 88 10}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_AA_2147980320_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.AA!MTB"
        threat_id = "2147980320"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {31 d1 89 ca c1 ea ?? 31 d1 89 ca c1 e2 ?? 31 d1 89 4d f4 30 c8 88 45 3d}  //weight: 8, accuracy: Low
        $x_2_2 = {48 89 c1 49 d3 e1 49 83 e9 ?? 49 83 f1 ff 48 89 d0 4c 09 c8 49 83}  //weight: 2, accuracy: Low
        $x_1_3 = "sc delete GoogleUpdate" ascii //weight: 1
        $x_3_4 = "%s\\bin\\uninstall.cmd" ascii //weight: 3
        $x_6_5 = "%s\\bin\\updater.exe" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_D_2147981056_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.D!MTB"
        threat_id = "2147981056"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {2b ce 48 8b d5 44 3b f1 41 0f 42 ce 8b d9 8b ce 44 8b c3 48 83 c1 14 48 03 cf e8 ?? ?? ?? ?? 8b 4f 0c 8d 04 33 33 d2 48 03 eb f7 f1 8b f2 44 2b f3}  //weight: 30, accuracy: Low
        $x_10_2 = {ff c2 83 fa 3f 7f 40 41 0f b6 40 01 49 ff c0 84 c0 75 d7 83 fa 08 7c 2f 41 0f 10 01 0f 11 85 a8 00 00 00 41 0f 10 49 10 0f 11 8d b8 00 00 00 41 0f 10 41 20}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_D_2147981056_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.D!MTB"
        threat_id = "2147981056"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "{\"type\":\"grabber_progress\",\"category\":\"*\",\"message\":\"working\",\"count\":0,\"ok\":true}" ascii //weight: 30
        $x_20_2 = "startDiscordTokenWatchR10AgentState" ascii //weight: 20
        $x_10_3 = "handleMessageR10AgentState" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_D_2147981056_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.D!MTB"
        threat_id = "2147981056"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "OlympicProject\\ModuleAutostart" ascii //weight: 1
        $x_1_2 = "Microsoft\\OneDrive" ascii //weight: 1
        $x_1_3 = "Mozilla Firefox\\firefox.exe" ascii //weight: 1
        $x_1_4 = "Brave-Browser\\Application\\brave.exe" ascii //weight: 1
        $x_1_5 = "Chromium\\Application\\chrome.exe" ascii //weight: 1
        $x_1_6 = "Application\\msedge.exe" ascii //weight: 1
        $x_1_7 = "taskkill /pid " ascii //weight: 1
        $x_1_8 = "browserInventory\":" ascii //weight: 1
        $x_1_9 = "input-logger-outbox." ascii //weight: 1
        $x_1_10 = "module-event\",\"payload" ascii //weight: 1
        $x_1_11 = "username\":" ascii //weight: 1
        $x_1_12 = "computer_name\":" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (10 of ($x*))
}

rule Trojan_Win64_Yogi_E_2147981156_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.E!MTB"
        threat_id = "2147981156"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b 0c ca 88 81 ?? 00 00 00 b0 ?? 34 ?? 88 81 ?? 00 00 00 b0 ?? 34 ?? 88 81 ?? 00 00 00}  //weight: 20, accuracy: Low
        $x_30_2 = {4f 8b 0c cb 4d 8b 1c 12 4c 03 d8 4f 89 9c 11 ?? 00 00 00 ff c1 4c 01 c0 49 83 c2 ?? 83 f9 ?? 76}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_E_2147981156_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.E!MTB"
        threat_id = "2147981156"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 0f be c2 4d 8b c2 6b c8 13 40 8a d7 2a d1 49 8d 48 02 80 c2 fd 41 32 54 1a 01 43 88 14 0a 49 ff c2 49 3b cb 72 d9}  //weight: 10, accuracy: High
        $x_10_2 = {41 0f be c1 49 8b d1 6b c8 57 41 02 ca 41 32 4c 19 01 43 88 0c 01 49 ff c1 48 8d 4a 02 49 3b cb 72 de}  //weight: 10, accuracy: High
        $x_5_3 = {ba 00 00 00 40 ff 15 ?? ?? ?? ?? 48 8b d8 48 83 f8 ff 74 3a 48 8d 0d ?? ?? ?? ?? 89 bd b0 04 00 00 e8 ?? ?? ?? ?? 4c 8b c0 48 89 7c 24 20 4c 8d 8d b0 04 00 00 48 8b cb 48 8d 15}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_5_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Yogi_KK_2147981206_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.KK!MTB"
        threat_id = "2147981206"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {45 0f b6 64 15 ff 41 c1 e4 10 45 09 dc 44 89 e5 c1 ed 12 41 c1 ec 0c 41 83 e4 3f 42 0f b6 6c 05 00 43 88 2c 0e 43 0f b6 2c 04 43 88 6c 0e 01 40 b5 3d 41 b4 3d 48 39 ca}  //weight: 20, accuracy: High
        $x_10_2 = {44 0f b6 54 13 ff 47 8b 1c 90 44 0f b6 14 13 47 8b 14 90 41 c1 e6 02 41 89 ef 41 c1 ef 04 45 09 f7 4c 63 f1 46 88 3c 37 49 ff c6 80 7c 13 ff 3d}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_KK_2147981206_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.KK!MTB"
        threat_id = "2147981206"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 0f b6 4c 08 fd 45 0f b6 0c 11 46 88 4c 00 fd 44 0f b6 4c 08 fe 45 0f b6 0c 11 46 88 4c 00 fe 44 0f b6 4c 08 ff 45 0f b6 0c 11 46 88 4c 00 ff 44 0f b6 0c 08 45 0f b6 0c 11 46 88 0c 00 48 83 c0 04 48 3d 0b 0b 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {41 83 e2 0f 45 0f b6 5c 14 02 41 c1 eb 06 47 8d 14 93 47 0f b6 14 0a 44 88 50 02 45 0f b6 54 14 02 41 83 e2 3f 47 0f b6 14 0a 44 88 50 03 48 83 c0 04 48 83 c2 03 48 39 ca}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_ARAX_2147981342_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.ARAX!MTB"
        threat_id = "2147981342"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {44 8d 40 01 40 8a d5 41 32 14 30 88 14 03 41 8b c0 44 3b c7 72 ea}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_ARAX_2147981342_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.ARAX!MTB"
        threat_id = "2147981342"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {30 ca ba 9d 32 4d f3 0f 45 d7 83 fb ff 89 d1 0f 44 cf 83 fe 0a 48 89 ee 89 44 24 50 0f 4d ca e9 3f ff ff ff}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_ARAZ_2147981343_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.ARAZ!MTB"
        threat_id = "2147981343"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 8d 0c 03 44 0f b6 01 8d 14 07 48 83 c0 01 44 31 c2 48 39 f0 88 11 72 e7}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_ARAZ_2147981343_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.ARAZ!MTB"
        threat_id = "2147981343"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {8d 48 3f 32 8c 05 c0 00 00 00 88 8c 05 d0 00 00 00 48 8d 40 01 48 8d 48 08 48 83 f9 0e 72 e1}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_MK_2147981552_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.MK!MTB"
        threat_id = "2147981552"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {44 0f b6 44 08 fd 41 31 d0 41 69 d0 ?? ?? ?? ?? 44 0f b6 44 08 fe 41 31 d0 45 69 c0 ?? ?? ?? ?? 0f b6 54 08 ff 44 31 c2}  //weight: 35, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_MK_2147981552_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.MK!MTB"
        threat_id = "2147981552"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {4c 31 c1 48 d3 e2 ?? ?? 80 f1 01 49 b8 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 4d 31 c8 f6 c1 01 4c 0f 45 c2 4c 09 c0 41 0f b6 52 02}  //weight: 20, accuracy: Low
        $x_15_2 = {41 0f b6 02 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 31 d1 48 d3 e0}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_MK_2147981552_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.MK!MTB"
        threat_id = "2147981552"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {44 0f b7 76 06 0f b7 46 14 44 8b a6 a0 00 00 00 44 8b be a4 00 00 00 48 03 f0 4b 8d 14 b6 48 c1 e2 03 48 8d 4e 18}  //weight: 20, accuracy: High
        $x_15_2 = {43 8d 04 64 c1 e0 02 8b 0c 08 89 4c 24 20 41 3b c9 ?? ?? ?? ?? ?? ?? 45 8b 68 1c 43 8d 04 29 3b c8}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_MK_2147981552_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.MK!MTB"
        threat_id = "2147981552"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "main: phantom ntdll set" ascii //weight: 15
        $x_10_2 = "main: after bypassAMSI" ascii //weight: 10
        $x_5_3 = "main: after bypassETW" ascii //weight: 5
        $x_3_4 = "main: after executeAPTChain" ascii //weight: 3
        $x_2_5 = "main: after obfuscateImports" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_MK_2147981552_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.MK!MTB"
        threat_id = "2147981552"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "$obfuscatedName += $quote + $char + $quote" ascii //weight: 10
        $x_5_2 = "} $action = New-ScheduledTaskAction -Execute $obfuscatedPath" ascii //weight: 5
        $x_3_3 = "Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction SilentlyContinue;" ascii //weight: 3
        $x_2_4 = "$fullTaskName -Confirm:$false -ErrorAction SilentlyContinue; } $originalPath" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_YBC_2147981620_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.YBC!MTB"
        threat_id = "2147981620"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {41 81 76 09 16 7d 02 e8 49 c1 dc 00 41 c1 46 0d 75 eb 02}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_ST_2147981626_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.ST!MTB"
        threat_id = "2147981626"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 c8 c0 e0 03 c0 e9 05 0a c8 43 02 8c 38 ?? ?? ?? ?? 41 32 cb 41 32 ce 88 0b 4c 3b cd 0f 82 2a ff ff ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_NB_2147981792_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.NB!MTB"
        threat_id = "2147981792"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b d8 44 8d 7f c1 48 85 c0 74 2d 4c 8d 4d 67 c7 45 67 00 00 00 00 44 8b c7 41 8b d7 48 8b c8 ff d6 c6 03 c3 4c 8d 4d 67 44 8b 45 67 41 8b d7 48 8b cb}  //weight: 2, accuracy: High
        $x_2_2 = {75 72 41 c1 c8 18 41 8b d0 41 8b c0 48 c1 e8 10 0f b6 c8 8b c2 48 c1 e8 18 46 0f b6 84 29 ?? ?? ?? 00 42 0f b6 84 28 ?? ?? ?? 00 c1 e0 08 44 0b c0 8b c2 48 c1 e8 08 0f b6 c8 41 c1 e0 08 42 0f b6 84 29 ?? ?? ?? 00 44 0b c0 0f b6 c2 41 c1 e0 08 42 0f b6 84 28 ?? ?? ?? 00 44 0b c0 41 8b c1 c1 e8 03 42 0f b6 84 28 ?? ?? ?? 00 c1 e0 18 44 33 c0}  //weight: 2, accuracy: Low
        $x_1_3 = "Host Process" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_AP_2147981932_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.AP!MTB"
        threat_id = "2147981932"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "payload launch: disk backend" ascii //weight: 10
        $x_2_2 = "Disk launch failed to write payload: " ascii //weight: 2
        $x_5_3 = "k_4b415d21dd22c2fa26897f66ec9fe9994f750956bd6f2d4a" ascii //weight: 5
        $x_6_4 = "DexClaude.exe" ascii //weight: 6
        $x_4_5 = "Chunk payload API selected but chunk_access_key is empty" ascii //weight: 4
        $x_3_6 = "Disk launch failed to write payload:" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_GX_2147982014_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.GX!MTB"
        threat_id = "2147982014"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {49 8b c0 48 8d 49 01 83 e0 0f 49 ff c0 0f b6 04 30 42 32 44 19 ff 88 41 ff 49 83 e9 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_GX_2147982014_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.GX!MTB"
        threat_id = "2147982014"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Yandex" ascii //weight: 1
        $x_1_2 = "Chrome Beta" ascii //weight: 1
        $x_1_3 = "Creating agent" ascii //weight: 1
        $x_1_4 = "clipboard-control" ascii //weight: 1
        $x_1_5 = "self-remove-control" ascii //weight: 1
        $x_1_6 = "input-logger-control" ascii //weight: 1
        $x_1_7 = "Software\\OlympicProject" ascii //weight: 1
        $x_1_8 = "HiddenDesktopStreamControl" ascii //weight: 1
        $x_1_9 = "Global\\OlympicIdentity-" ascii //weight: 1
        $x_1_10 = "olympic-client-remove-" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_F_2147982099_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.F!MTB"
        threat_id = "2147982099"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {33 4a fc 33 c1 33 c7 81 c7 ?? ?? ?? ?? 89 84 24 90 02 00 00 49 83 e8 ?? 75}  //weight: 30, accuracy: Low
        $x_20_2 = {48 8d 40 04 69 d1 ?? ?? ?? ?? 81 c2 ?? ?? ?? ?? 33 50 fc 89 94 24 90 02 00 00 49 83 e8 ?? 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_F_2147982099_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.F!MTB"
        threat_id = "2147982099"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 8b d0 41 8b c0 41 ff c0 69 f6 0d 66 19 00 83 e0 1f 81 c6 5f f3 6e 3c 8b ce c1 e9 10 41 32 0c 16 41 32 0c 01 41 88 0c 16 44 3b c7}  //weight: 10, accuracy: High
        $x_5_2 = {80 7c 24 5a 50 0f 85 ?? ?? ?? ?? 80 7c 24 5b 4b 0f 85 ?? ?? ?? ?? 80 7c 24 5c 31 0f 85 ?? ?? ?? ?? 80 7c 24 5d 30}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_SX_2147982104_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.SX!MTB"
        threat_id = "2147982104"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "b36_bot" ascii //weight: 1
        $x_1_2 = "beacon.log" ascii //weight: 1
        $x_1_3 = "CMD_EXEC: start" ascii //weight: 1
        $x_1_4 = "WIPE: terminating" ascii //weight: 1
        $x_1_5 = "[FAILOVER] startup" ascii //weight: 1
        $x_1_6 = "beacon_dispatch_cmd" ascii //weight: 1
        $x_1_7 = "sandbox_should_beacon" ascii //weight: 1
        $x_1_8 = "[GATE] clean -> beacon" ascii //weight: 1
        $x_1_9 = "[CHK] dispatching CMD_EXEC" ascii //weight: 1
        $x_1_10 = "REHOME: probing new domain" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_DS_2147982301_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.DS!MTB"
        threat_id = "2147982301"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 14 01 31 ca 88 14 08 48 ff c1 48 83 f9 ?? 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_2147982333_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi!atmn"
        threat_id = "2147982333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "HostsProtectorService" ascii //weight: 3
        $x_2_2 = "ProtectAndLock" ascii //weight: 2
        $x_2_3 = "ApplyHardenedAcl" ascii //weight: 2
        $x_2_4 = "ApplyBrowserPolicies" ascii //weight: 2
        $x_3_5 = "109.120.137.118 steamcommunity.com" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_2147982333_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi!atmn"
        threat_id = "2147982333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Usage: miner.exe [options]" ascii //weight: 3
        $x_3_2 = "Pool login rejected: check pool address / wallet" ascii //weight: 3
        $x_3_3 = "MSR mod skipped: run as Administrator with WinRing0x64.sys next to the exe" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_2147982333_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi!atmn"
        threat_id = "2147982333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "chgport.exe" wide //weight: 3
        $x_3_2 = "g_module_open_utf8" ascii //weight: 3
        $x_3_3 = "Debugger detected!" ascii //weight: 3
        $x_3_4 = "WriteProcessMemory" ascii //weight: 3
        $x_3_5 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 3
        $x_1_6 = "ChgUpSvc" wide //weight: 1
        $x_1_7 = "schtasks /create /tn \"ChgUpdate\" /tr \"%s\" /sc daily /st 09:00 /f" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((5 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Yogi_AR_2147982462_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.AR!MTB"
        threat_id = "2147982462"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {43 8d 04 90 48 63 d0 43 8d 04 13 48 63 c8 41 ff c2 41 8b 04 8c 41 8b c9 d3 e8 42 30 04 32 41 83 fa}  //weight: 15, accuracy: High
        $x_5_2 = {43 8b 14 94 43 8d 04 91 d3 ea 41 ff c2 4c 63 c0 43 30 14 30 41 83 fa}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_H_2147982653_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.H!MTB"
        threat_id = "2147982653"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 8b c7 41 8b 0c 80 80 3c 31 72 75 31 80 7c 31 01 72 75 2a 80 7c 31 02 5f 75 23 80 7c 31 03 6d 75 1c 80 7c 31 04 61 75 15 80 7c 31 05 70 75 0e 80 7c 31 06 70 75 07 80 7c 31 07 65}  //weight: 20, accuracy: High
        $x_10_2 = {41 b9 04 00 00 00 8b d8 41 b8 00 30 00 00 ff 15 ?? ?? ?? ?? 4c 8d 4c 24 44 4c 89 7c 24 20 48 8b d0 44 8b c3 48 8b cf 4c 8b e8 ff 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_H_2147982653_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.H!MTB"
        threat_id = "2147982653"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "press D to destruct" ascii //weight: 1
        $x_1_2 = "loading driver..." ascii //weight: 1
        $x_1_3 = "journal cleared" ascii //weight: 1
        $x_1_4 = "csrss handles cleaned" ascii //weight: 1
        $x_1_5 = "memory strings cleared" ascii //weight: 1
        $x_1_6 = "[+] %s" ascii //weight: 1
        $x_1_7 = "driver_Release" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_SJ_2147982736_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.SJ!MTB"
        threat_id = "2147982736"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "https://dpaste.com/CV57VCUBW.txt" ascii //weight: 1
        $x_1_2 = "%ssafnote.tmp" ascii //weight: 1
        $x_1_3 = "hostinject.bin" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_OR_2147982907_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.OR!MTB"
        threat_id = "2147982907"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 8b f9 48 8b 58 18 48 85 db 74 3b 4c 8b 5b 10 48 83 c3 10 4c 3b db 74 2e 0f 1f 44 00 00 49 8b 4b 60 48 85 c9 74 18 41 0f b7 43 58 66 85 c0 74 0e 8b d0 48 d1 ea e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_GB_2147982908_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.GB!MTB"
        threat_id = "2147982908"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 8c 24 80 02 00 00 48 8d 40 04 69 d1 0d 66 19 00 81 c2 5f f3 6e 3c 33 50 fc 89 94 24 80 02 00 00 49 83 e8 01 75 d9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_GQ_2147982994_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.GQ!MTB"
        threat_id = "2147982994"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4d 33 ff 49 8b c7 49 97 49 97 0f 01 f9 48 c1 e2 20 48 0b c2 4c 8b f0 49 c7 c4 00 00 00 00 49 83 c4 01 49 83 ec 01 49 bd 00 28 6b ee 00 00 00 00 53 d9 fc 5b 0f 01 f9 48 c1 e2 20 48 0b c2 49 2b c6 49 3b c5 72}  //weight: 10, accuracy: High
        $x_1_2 = "CreateBuglyAgent" ascii //weight: 1
        $x_1_3 = "client_extension.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_AJ_2147983462_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.AJ!MTB"
        threat_id = "2147983462"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {4d 8b 04 09 4c 33 c0 44 8b 1d ?? ?? ?? ?? 65 48 8b 34 25 ?? ?? ?? ?? 4e 8b 1c de 4f 89 84 0b ?? ?? ?? ?? ff c2 49 03 c2 49 83 c1}  //weight: 11, accuracy: Low
        $x_9_2 = {41 0f b6 14 2f c1 e0 06 44 0f b6 b4 14 ?? ?? ?? ?? 44 0b f0 83 ff 02 0f 83 ?? ?? ?? ?? 83 c7 06 48 ff c5 44 89 f0 49 39 ed}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_BB_2147983627_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.BB!MTB"
        threat_id = "2147983627"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {40 00 00 c0 2e 70 64 61 74 61 00 00 40 4f 01 00 00 50 60 00 00 50 01 00 00 f0 5f}  //weight: 10, accuracy: High
        $x_10_2 = {60 2e 76 6d 70 31 00 00 00 98 bd 20 00 00 50 77 00 00 be 20 00 00 e2 76}  //weight: 10, accuracy: High
        $x_10_3 = {2e 76 6d 70 30 00 00 00 94 9f 15 00 00 b0 61 00 00 a0 15 00 00 42 61}  //weight: 10, accuracy: High
        $x_10_4 = {40 00 00 40 2e 66 70 74 61 62 6c 65 00 01 00 00 00 a0 61 00 00 02 00 00 00 40 61}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_LM_2147983685_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.LM!MTB"
        threat_id = "2147983685"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {d3 3b d3 7d ?? 48 63 ca 48 03 cf 2b da 8b c3 0f 1f 44 00 00 80 31 aa 48 8d 49 01 48 ff c8}  //weight: 20, accuracy: Low
        $x_10_2 = {0f b6 8c 10 f0 6b 02 00 48 83 c0 02 80 f1 4b 88 8c 10 8e 1d 03 00 0f b6 8c 10 ef 6b 02 00 80 f1 4b 88 8c 10 8f 1d 03 00 48 83 f8 2a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_J_2147983714_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.J!MTB"
        threat_id = "2147983714"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {41 c1 eb 08 8b fe 45 8b e3 44 88 4c 24 79 41 c1 ec 08 41 33 c7 83 e7 03 44 88 5c 24 7a 45 33 d2 44 88 64 24 7b 85 c9}  //weight: 15, accuracy: High
        $x_10_2 = {45 0f b6 0c 1a 8b d0 43 0f b6 0c 3b 4d 8d 5b 01 d3 ea 41 03 c1 42 32 54 1c 77 41 32 d1 41 88 14 1a 45 8d 52 01 48 83 ef 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_MKA_2147983820_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.MKA!MTB"
        threat_id = "2147983820"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {c6 44 3d 00 00 4c 8b bc 24 90 01 00 00 48 8d 84 24 a0 01 00 00 48 8d ac 24 c0 01 00 00 48 89 ac 24 b0 01 00 00 49 39 c7}  //weight: 20, accuracy: High
        $x_15_2 = {48 8b 84 24 70 03 00 00 48 8d 7b 03 c6 04 18 00 48 8b ac 24 70 ?? ?? ?? 48 89 9c 24 78 03 00 00 48 39 f5}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_LR_2147983888_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.LR!MTB"
        threat_id = "2147983888"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {8b 44 24 2c ff 44 24 2c 48 98 8b 54 24 2c 41 89 d1 41 83 e1 49 41 89 d2 83 ca 49 41 0f af d1 41 83 f1 49 41 81 e2 b6 00 00 00 45 0f af d1 44 01 d2 30 54 04 30 8b 44 24 2c 83 f8 06}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_LR_2147983888_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.LR!MTB"
        threat_id = "2147983888"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {66 89 5c 24 34 c0 e8 04 4c 8d 8d 78 01 00 00 0f b6 c8 48 8d 54 24 30 41 80 e0 0f 89 9d 78 01 00 00 41 0f b6 c0 66 83 c1 61 66 83 c0 61}  //weight: 20, accuracy: High
        $x_10_2 = {45 0f b6 0c 1a 8b d0 43 0f b6 0c 23 4d 8d 5b 01 d3 ea 41 03 c1 42 32 94 1d e7 03 00 00 41 32 d1 41 88 14 1a 45 8d 52 01 48 83 ef 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_LR_2147983888_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.LR!MTB"
        threat_id = "2147983888"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b 57 50 49 8b c1 44 0f b7 47 48 0f b6 0a c1 c8 0d 80 f9 61 72 ?? 48 83 c0 e0 48 03 c1 49 03 d3 66 45 03 c2}  //weight: 20, accuracy: Low
        $x_10_2 = {0f be 02 48 ff c2 c1 c9 0d 03 c8 40 38 2a 75 ?? 81 f9 b8 0a 4c 53 75 ?? 42 8b 4c 03 1c 41 0f b7 12 49 03 c8 44 8b 34 91 4d 03 f0 4c 89 74 24 20 66 45 03 dc}  //weight: 10, accuracy: Low
        $x_5_3 = "\\*.*\" /s /d >nul 2>nul" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_BC_2147984184_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.BC!MTB"
        threat_id = "2147984184"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {0f b6 08 32 4c 24 0f 41 88 09 48 83 c0 01 49 83 c1 01 48 39 d0 75}  //weight: 3, accuracy: High
        $x_1_2 = "encrypted_key" ascii //weight: 1
        $x_1_3 = "credit_cards" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_SP_2147985000_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.SP!MTB"
        threat_id = "2147985000"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "beacon" ascii //weight: 1
        $x_1_2 = "hello\",\"host" ascii //weight: 1
        $x_1_3 = "no keystrokes yet" ascii //weight: 1
        $x_1_4 = "shot.png" ascii //weight: 1
        $x_1_5 = "reverse shell ->" ascii //weight: 1
        $x_1_6 = "payload.exe" ascii //weight: 1
        $x_1_7 = "set_monitor: switching..." ascii //weight: 1
        $x_1_8 = "kind\":\"creds\",\"out" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_G_2147985032_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.G!MTB"
        threat_id = "2147985032"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "type\":\"LAN_SCAN\",\"success\":false,\"error\":\"no private LAN interface\"}" ascii //weight: 40
        $x_30_2 = "type\":\"FM_ZIP_DONE\",\"error\":\"zip already running\",\"success\":false}" ascii //weight: 30
        $x_20_3 = "type\":\"WEBCAM_SHOT\",\"success\":true,\"streaming\":true}" ascii //weight: 20
        $x_10_4 = "type\":\"KILL_UAC_OK\",\"success\":true}" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_K_2147985059_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.K!MTB"
        threat_id = "2147985059"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {f3 0f 7f 84 24 80 00 00 00 c6 44 24 70 00 0f 57 c0 0f 11 44 24 48 4c 89 64 24 58 4c 89 64 24 60 4c 8d b4 24 20 01 00 00 66 48 0f 7e fe 66 0f 6f c6 66 0f 73 d8 08}  //weight: 20, accuracy: High
        $x_10_2 = {48 83 bc 24 58 01 00 00 0f 48 0f 47 94 24 40 01 00 00 4c 89 64 24 20 4c 8d 8c 24 18 01 00 00 44 8b 84 24 50 01 00 00 48 8b cb ff 15}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_L_2147985546_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.L!MTB"
        threat_id = "2147985546"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b 84 24 88 00 00 00 48 89 18 8b 05 ?? ?? ?? ?? 48 8b 8c 24 90 00 00 00 89 01 48 8b 94 24 80 01 00 00 48 83 fa 0f}  //weight: 20, accuracy: Low
        $x_10_2 = {49 3b c9 73 59 0f b6 01 24 c0 3c 80 75 50 48 ff c1 ff c2 41 3b d0 7c e8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_M_2147985547_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.M!MTB"
        threat_id = "2147985547"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {c7 45 c7 4b 44 42 4d c7 45 cb 01 00 00 00 89 5d cf 4c 89 65 b7}  //weight: 15, accuracy: High
        $x_10_2 = {4c 2b f6 66 0f 70 c9 00 0f 54 0d ?? ?? ?? ?? 66 0f 67 c9 66 0f 67 c9 0f 57 c8 0f 57 0d ?? ?? ?? ?? 66 0f 7e c8 49 83 fe 19}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Yogi_N_2147985699_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yogi.N!MTB"
        threat_id = "2147985699"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {b8 39 8e e3 38 f7 e1 c1 ea 03 8d 04 d2 c1 e0 02 2b c8 0f b6 04 19 42 88 44 34 48 49 ff c6 49 83 fe 0c}  //weight: 15, accuracy: High
        $x_10_2 = {44 2b c2 48 c7 44 24 20 00 00 00 00 4c 8d 4d e8 49 8b ce ff 15 ?? ?? ?? ?? 8b f0 49 8b ce ff 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

