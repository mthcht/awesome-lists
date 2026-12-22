rule Trojan_Win64_ValleyRAT_PAHM_2147947493_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.PAHM!MTB"
        threat_id = "2147947493"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8d 4c 24 40 ?? ?? 48 8b 44 24 40 48 2b 44 24 30 0f 57 c9 f2 48 0f 2a c8 0f 57 c0 f2 48 0f 2a 44 24 38 f2 0f 5e c8 66 0f 2f f1}  //weight: 2, accuracy: Low
        $x_2_2 = {48 8b 44 24 48 48 2b 44 24 30 0f 57 c9 f2 48 0f 2a c8 0f 57 c0 f2 48 0f 2a 44 24 38 f2 0f 5e c8 f2 ?? ?? ?? ?? ?? ?? ?? f2 0f 2c c1 3d 88 13 00 00 7e}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_TBK_2147948769_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.TBK!MTB"
        threat_id = "2147948769"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "yehbe253" ascii //weight: 1
        $x_1_2 = "\\Telegram.lnk" ascii //weight: 1
        $x_1_3 = "C:\\Users\\Public\\Desktop\\QQ.lnk" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_ABK_2147948770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.ABK!MTB"
        threat_id = "2147948770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f 10 04 02 66 0f ef c1 0f 11 04 02 0f ?? 44 02 10 66 0f ef c1 0f 11 44 02 ?? 83 c0 ?? 3b c6 72}  //weight: 2, accuracy: Low
        $x_2_2 = {80 34 10 58 40 3b c1 72}  //weight: 2, accuracy: High
        $x_2_3 = "xyz/" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_CBK_2147955196_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.CBK!MTB"
        threat_id = "2147955196"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {89 d1 d3 e8 89 c1 48 8b 44 24 ?? 33 08 89 08 48 8b 44 24 ?? 48 83 c0 01 48 89 44 24}  //weight: 2, accuracy: Low
        $x_2_2 = {d3 e0 89 c0 48 31 c2 48 8b 44 24 ?? 8b 08 48 01 d1 89 08 48 8b 44 24 ?? 48 83 c0 ?? 48 89 44 24 ?? e9}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_BA_2147957459_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.BA!MTB"
        threat_id = "2147957459"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8b 44 24 20 ff c0 89 44 24 20 83 7c 24 20 40 ?? ?? 48 63 44 24 20 0f b6 44 04 50 83 f0 ?? 48 63 4c 24 20 88 44 0c 50 48 63 44 24 20 0f b6 84 04 ?? ?? ?? ?? 83 f0 5c 48 63 4c 24 20}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_NW_2147958301_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.NW!MTB"
        threat_id = "2147958301"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 54 24 ?? 0f b6 04 02 33 c1 48 63 4c 24 ?? 48 8b 54 24 ?? 48 ff ca 48 6b d2 ?? 48 03 4c 24 ?? 88 04 11 48}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_AMV_2147959006_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.AMV!MTB"
        threat_id = "2147959006"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 8b c8 49 f7 e0 49 8b c0 48 2b c2 48 d1 e8 48 03 c2 48 c1 e8 04 48 6b c0 17 48 2b c8 48 8d 05 ?? ?? ?? ?? 8a 04 01 41 30 04 18 49 ff c0 4c 3b c5 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_GDZ_2147959085_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GDZ!MTB"
        threat_id = "2147959085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {ba 04 01 00 00 48 8d 4c 24 20 ff 15 ?? ?? ?? ?? 48 8d 15 fc 22 00 00 48 8d 4c 24 20 ff 15 ?? ?? ?? ?? 48 8d 4c 24 20 ff 15 ?? ?? ?? ?? 48 89 05 47 46 00 00 48 85 c0 0f 84 ?? ?? ?? ?? 48 8d 15 e7 22 00 00 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b 0d 27 46 00 00 48 8d 15 e0 22 00 00 48 89 05 f9 45 00 00 ff 15}  //weight: 10, accuracy: Low
        $x_1_2 = "\\_\\_\\document.bat" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_PAHN_2147961960_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.PAHN!MTB"
        threat_id = "2147961960"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 55 74 48 8b 45 00 48 01 d0 0f b6 00 8b 4d 74 48 8b 55 00 48 01 ca 32 45 7b 88 02 0f b6 45 fe 00 45 7b 83 45 74 01 8b 45 74 3b 45 14 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_LM_2147962903_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.LM!MTB"
        threat_id = "2147962903"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 43 10 48 ff c7 80 74 07 ff 22 48 ff c9}  //weight: 20, accuracy: High
        $x_10_2 = {c7 85 a0 04 00 00 57 72 69 74 c7 85 a4 04 00 00 65 50 72 6f c7 85 a8 04 00 00 63 65 73 73 c7 85 ac 04 00 00 4d 65 6d 6f 66 c7 85 b0 04 00 00 72 79}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_ARA_2147963820_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.ARA!MTB"
        threat_id = "2147963820"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {42 0f b6 84 22 90 af 01 00 30 04 31 48 ff c1 eb da}  //weight: 2, accuracy: High
        $x_2_2 = {48 8b c1 83 e0 0f 42 02 94 20 60 1a 00 00 80 f2 aa 80 ea 55 88 94 0c 20 06 00 00 48 ff c1 eb c1}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_ARA_2147963820_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.ARA!MTB"
        threat_id = "2147963820"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {c7 45 bc 63 00 2f 00 c7 45 c0 44 00 6f 00 c7 45 c4 77 00 6e 00 c7 45 c8 6c 00 6f 00 c7 45 cc 61 00 64 00 c7 45 d0 73 00 2f 00 c7 45 d4 31 00 2e 00 c7 45 d8 62 00 69 00 c7 45 dc 6e 00 00 00 e8 45 2c 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_PGVA_2147964550_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.PGVA!MTB"
        threat_id = "2147964550"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 8b 7c 24 78 49 31 f1 49 c1 c9 18 4d 01 ca 4c 89 94 24 38 01 00 00 49 31 ca 48 8d 0c 2f 49 c1 ca 10 4c 01 c1 4c 01 d6 4c 89 94 24 90 01 00 00 48 89 b4 24 88 01 00 00 48 31 ca 4c 31 ce}  //weight: 5, accuracy: High
        $x_5_2 = {f3 0f 6f 00 48 83 c2 10 66 0f ef 42 f0 48 83 c0 10 66 0f ef 42 30 0f 11 40 f0 48 39 d1 75 e1}  //weight: 5, accuracy: High
        $x_5_3 = {48 89 c2 83 e2 07 0f b6 54 14 [0-2] 30 54 05 00 48 83 c0 01 [0-1] 39 [0-1] 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_ValleyRAT_ABMV_2147964912_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.ABMV!MTB"
        threat_id = "2147964912"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {33 d2 48 8b c1 49 f7 f0 42 0f b6 04 0a 30 04 19 48 ff c1 48 3b ce 72}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_ABWV_2147965105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.ABWV!MTB"
        threat_id = "2147965105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 89 d1 48 89 d0 83 e0 1f 83 e1 0f 41 8a 0c 08 41 32 0c 01 89 d0 41 32 0c 12 41 0f af c3 83 c0 0d 31 c8 88 04 16 48 ff c2 eb d0}  //weight: 5, accuracy: High
        $x_2_2 = {73 00 63 00 68 00 74 00 61 00 73 00 6b 00 73 00 20 00 2f 00 43 00 72 00 65 00 61 00 74 00 65 00 20 00 2f 00 46 00 20 00 2f 00 54 00 4e 00 20 00 22 00 [0-11] 22 00 20 00 2f 00 54 00 52 00 20 00 22 00 22 00 25 00 73 00 22 00 22 00 20 00 2f 00 53 00 43 00 20 00 4f 00 4e 00 4c 00 4f 00 47 00 4f 00 4e 00 20 00 2f 00 52 00 4c 00 20 00 48 00 49 00 47 00 48 00 45 00 53 00 54 00}  //weight: 2, accuracy: Low
        $x_2_3 = {73 63 68 74 61 73 6b 73 20 2f 43 72 65 61 74 65 20 2f 46 20 2f 54 4e 20 22 [0-11] 22 20 2f 54 52 20 22 22 25 73 22 22 20 2f 53 43 20 4f 4e 4c 4f 47 4f 4e 20 2f 52 4c 20 48 49 47 48 45 53 54}  //weight: 2, accuracy: Low
        $x_1_4 = "Debugger detected" ascii //weight: 1
        $x_1_5 = "Task persistence added" ascii //weight: 1
        $x_1_6 = "XOR Decrypted" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_2_*) and 3 of ($x_1_*))) or
            ((1 of ($x_5_*) and 2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ValleyRAT_ABVS_2147966047_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.ABVS!MTB"
        threat_id = "2147966047"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 d2 49 8b c2 49 f7 f1 42 8a 04 02 41 30 04 0a 49 ff c2 4d 3b d3 72}  //weight: 5, accuracy: High
        $x_1_2 = "CreateStealthShortcut" ascii //weight: 1
        $x_1_3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_4 = "PersistFile" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_LR_2147967096_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.LR!MTB"
        threat_id = "2147967096"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "32"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {4c 89 b4 24 e8 04 00 00 4c 89 bc 24 e0 04 00 00 c7 85 70 02 00 00 68 00 74 00 c7 85 74 02 00 00 74 00 70 00 c7 85 78 02 00 00 3a 00 2f 00 c7 85 7c 02 00 00 2f 00 32 00 c7 85 80 02 00 00 33 00 2e 00 c7 85 84 02 00 00 32 00 32 00 c7 85 88 02 00 00 36 00 2e 00 c7 85 8c 02 00 00 35 00 37 00 c7 85 90 02 00 00 2e 00 36 00 c7 85 94 02 00 00 39 00 3a 00 c7 85 98 02 00 00 37 00 37 00 c7 85 9c 02 00 00 38 00 39 00 c7 85 a0 02 00 00 2f 00 70 00 c7 85 a4 02 00 00 6f 00 63 00 c7 85 a8 02 00 00 6b 00 65 00}  //weight: 20, accuracy: High
        $x_1_2 = "URLDownloadToFileW" ascii //weight: 1
        $x_2_3 = "IsDebuggerPresent" ascii //weight: 2
        $x_4_4 = "CreateToolhelp32Snapshot" ascii //weight: 4
        $x_5_5 = "SetUnhandledExceptionFilter" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_LRA_2147967100_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.LRA!MTB"
        threat_id = "2147967100"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 45 64 6f 00 63 00 c7 45 68 6b 00 65 00 c7 45 6c 74 00 2e 00 c7 45 70 65 00 78 00 c7 45 74 65 00 00 00 c7 85 80 00 00 00 43 00 3a 00 c7 85 84 00 00 00 2f 00 55 00 c7 85 88 00 00 00 73 00 65 00 c7 85 8c 00 00 00 72 00 73 00 c7 85 90 00 00 00 2f 00 50 00 c7 85 94 00 00 00 75 00 62 00 c7 85 98 00 00 00 6c 00 69 00 c7 85 9c 00 00 00 63 00 2f 00 c7 85 a0 00 00 00 44 00 6f 00 c7 85 a4 00 00 00 77 00 6e 00 c7 85 a8 00 00 00 6c 00 6f 00 c7 85 ac 00 00 00 61 00 64 00 c7 85 b0 00 00 00 73 00 2f 00}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_ZNE_2147967578_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.ZNE!MTB"
        threat_id = "2147967578"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 30 02 48 ff c2 44 8b 0d ?? ?? ?? ?? 48 8b ca 49 2b cf 41 80 c0 ?? 49 3b c9 72}  //weight: 5, accuracy: Low
        $x_5_2 = {32 d2 c0 e1 04 41 ff c1 0a ca 41 88 4d 00 49 ff c5 49 ff c0 49 ff c0 4d 3b c4}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_ABRS_2147967643_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.ABRS!MTB"
        threat_id = "2147967643"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 d2 49 8b c2 49 f7 f1 42 8a 04 02 41 30 04 0a 49 ff c2 4d 3b d3 72 e8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_NV_2147969427_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.NV!MTB"
        threat_id = "2147969427"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {f7 e1 8b c1 2b c2 d1 e8 03 c2 c1 e8 08 69 c0 c8 01 00 00 2b c8 b8 cd cc cc cc 41 f7 e2 80 c1 36 43 30 0c 02 41 8d 4b 01 c1 ea 03 45 33 db}  //weight: 2, accuracy: High
        $x_2_2 = {49 8d 04 36 48 89 73 08 4c 8b 74 24 50 48 89 43 10 89 6b 18 48 8b 4b 10 4c 8b c7 49 8b d4}  //weight: 2, accuracy: High
        $x_1_3 = "runas" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_NV_2147969427_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.NV!MTB"
        threat_id = "2147969427"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 12 48 89 c1 ff d2 84 c0 74 35 48 8b 45 10 48 83 c0 08 48 89 c1 e8 65 6a 00 00 84 c0 74 55 48 8b 45 10 48 83 c0 08 48 89 c1 e8 81 6a 00 00 48 8b 10 48 83 c2 10 48 8b 12 48 89 c1 ff d2 eb 34 48 8b 45 10 48 83 c0 10 48 89 c1}  //weight: 2, accuracy: High
        $x_2_2 = {48 89 10 c7 45 fc ?? 01 00 00 8b 4d fc 48 8b 45 10 48 8b 40 08 48 8b 55 10 48 8b 52 08 8b 12 31 ca 89 10 b8 00 00 00 00 85 c0 74 0a 48 8b 4d 10 e8 84 a5 03 00}  //weight: 2, accuracy: Low
        $x_1_3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_4 = "Application Data\\Microsoft\\EdgeUpdate" ascii //weight: 1
        $x_1_5 = "index_jisu_1.0.json" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_AHB_2147969438_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.AHB!MTB"
        threat_id = "2147969438"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {f3 42 0f 6f 04 30 0f 57 c1 f3 0f 7f 04 18 8d 42 ?? 83 c2 ?? f3 42 0f 6f 04 30 0f 57 c1 f3 0f 7f 04 18 45 3b c1 72}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_SPK_2147971016_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.SPK!MTB"
        threat_id = "2147971016"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 f8 48 8b 4d f0 48 01 c1 48 89 4d e0 0f b6 09 0f b6 45 eb 31 c1 48 8b 45 e0 88 08 eb}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_KK_2147971558_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.KK!MTB"
        threat_id = "2147971558"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 83 90 00 00 00 49 ff c3 42 80 74 18 ff cc 48 ff c9}  //weight: 20, accuracy: High
        $x_10_2 = "%4d.%2d.%2d-%2d:%2d:%2d" ascii //weight: 10
        $x_5_3 = "onlyloadinmyself" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_KK_2147971558_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.KK!MTB"
        threat_id = "2147971558"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\DisplaySessionContainers.log" ascii //weight: 10
        $x_5_2 = "C:\\ProgramLog\\Windows\\AppData\\Local\\Microsoft\\Log\\TGFile.exe" ascii //weight: 5
        $x_3_3 = "~p1:203.91.74.177~o1:6677~t1:1" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_PAHR_2147972668_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.PAHR!MTB"
        threat_id = "2147972668"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 63 44 24 60 80 b4 05 ?? ?? 00 00 09 8b 44 24 60 03 c6 89 44 24 60 8b 44 24 60 83 f8 ?? 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_PAHS_2147972669_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.PAHS!MTB"
        threat_id = "2147972669"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b c1 42 8a 04 10 32 04 13 88 02 8d 41 01 48 ff c2 83 f8 ?? 1b c9 23 c8 49 83 e8 01 75 e2}  //weight: 5, accuracy: Low
        $x_5_2 = {41 8b c0 8a 04 ?? 41 32 04 0a 88 01 41 8d 40 01 48 ff c1 3b c6 45 1b c0 44 23 c0 49 83 eb 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_ValleyRAT_LRB_2147972729_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.LRB!MTB"
        threat_id = "2147972729"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 84 8d 20 ff ff ff 31 84 8d 24 ff ff ff 41 3b ce}  //weight: 20, accuracy: High
        $x_10_2 = {c1 e0 10 0b c8 0f b6 7a 0f 0f b6 42 02 c1 e0 08 0b c8 89 7d e4 0f b6 42 03 0b c8 0f b6 42 05 33 8d f8 fc ff ff}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_PAHT_2147972979_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.PAHT!MTB"
        threat_id = "2147972979"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b c1 48 8d 52 01 [0-1] 0f b6 04 ?? 41 32 44 ?? ff 88 42 ff 8d 41 01 83 f8 20 41 8b ce 0f 42 c8 ?? 83 ?? 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_DB_2147973356_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.DB!MTB"
        threat_id = "2147973356"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {ba ff ff 00 00 c7 44 24 50 00 00 04 00 41 b8 01 10 00 00 c7 44 24 20 04 00 00 00 ff 15 ?? ?? ?? ?? 48 8b 8e b0 00 00 00 4c 8d 4c 24 50 ba ff ff 00 00 c7 44 24 50 00 00 04 00 41 b8 02 10 00 00 c7 44 24 20 04 00 00 00 ff 15}  //weight: 10, accuracy: Low
        $x_10_2 = {48 8b f8 48 85 c0 74 14 33 d2 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b cf ff 15 ?? ?? ?? ?? 48 ff c3 48 83 fb 03 75 ce}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_DB_2147973356_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.DB!MTB"
        threat_id = "2147973356"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Binance" ascii //weight: 1
        $x_1_2 = "Exodus" ascii //weight: 1
        $x_1_3 = "Electrum" ascii //weight: 1
        $x_2_4 = "keylog:error:hook_failed" ascii //weight: 2
        $x_2_5 = "keylog:started" ascii //weight: 2
        $x_1_6 = "offline: file create fail" ascii //weight: 1
        $x_1_7 = "keylog:history:" ascii //weight: 1
        $x_1_8 = "privacy:freeze:on" ascii //weight: 1
        $x_1_9 = "shell already running" ascii //weight: 1
        $x_1_10 = "screen:lock" ascii //weight: 1
        $x_1_11 = "net:blockip" ascii //weight: 1
        $x_1_12 = "process:kill" ascii //weight: 1
        $x_2_13 = "reg.exe save HKLM\\SAM \"%s\\sam.hiv\" /y >nul 2>&1" ascii //weight: 2
        $x_2_14 = "reg.exe save HKLM\\SYSTEM \"%s\\sys.hiv\" /y >nul 2>&1" ascii //weight: 2
        $x_2_15 = "C:\\TEMP\\kl_inst.dat" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_DB_2147973356_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.DB!MTB"
        threat_id = "2147973356"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {04 00 cc 41 52 41 53 4c 8b dc 4c 2b d8 72 24 65 4c 8b 14 25 10 00 00 00 4d 3b da 73 16 49 81 e3 00 f0 ff ff 49 81 ea 00 10 00 00 41 85 02 4d 3b d3 77 f1 41 5b 41 5a c3}  //weight: 10, accuracy: High
        $x_10_2 = {66 0f 6c d1 66 0f ef c9 66 0f 76 d1 66 0f 70 da b1 66 0f db da 66 0f 76 c1 66 0f 70 c8 b1 66 0f db c8 66 0f 6b d9 0f 50 cb 31 c0 85 c9 74}  //weight: 10, accuracy: High
        $x_10_3 = {b6 57 01 8d 4a 9f 44 8d 42 e0 80 f9 1a 41 0f b6 c8 0f 43 ca 44 0f b6 47 02 41 8d 50 9f 45 8d 48 e0 80 fa 1a 41 0f b6 d1 41 0f 43 d0 44 0f b6 4f 03 45 8d 41 9f 45 8d 51 e0 41 80 f8 1a 45 0f b6 c2 45 0f 43 c1 44 8b 57 04 45 8d 4a 9f 45 8d 5a e0 41 80 f9 1a 45 0f b6 cb}  //weight: 10, accuracy: High
        $x_10_4 = {97 00 00 00 80 7c 11 ff 4c 75 16 80 3c 11 8b 75 10 80 7c 11 01 d1 75 09 80 7c 11 02 b8 74 7f 66 90 42 80 7c 01 fc 4c 75 c8 42 80 7c 01 fd 8b 75 c0 42 80 7c 01 fe d1 75 b8 42 80 7c 01 ff b8 75 b0 41 ba 01 00 00 00 49 29 d2 31 c0 49 83 fa 05 0f}  //weight: 10, accuracy: High
        $x_10_5 = "MKG)+<L.MJ@'<3*OO)@!WY\".^\\N'U%V>XZ3E:U&YNA<A#3MH)Q[F?3,Y\"8W/\"@6.H4!%D@2QW!IZ(X9-TX\"0MY:96" ascii //weight: 10
        $x_10_6 = "90=Y'>M1)1U;@#C_+1@%(2,?OX;&$SDO;,7I`VQG:U?YB*\\@]2YW;<@)4]U7H'-AI+8(JZY1.<K](7(KMP6'J87Z" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_ValleyRAT_EM_2147973551_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.EM!MTB"
        threat_id = "2147973551"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {42 80 3c 01 63 75 38 42 80 7c 01 01 6f 75 30 42 80 7c 01 02 64 75 28 42 80 7c 01 03 65 75 20 42 80 7c 01 04 6d 75 18 42 80 7c 01 05 61 75 10 42 80 7c 01 06 72 75 08 42 80 7c 01 07 6b}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_AHA_2147973729_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.AHA!MTB"
        threat_id = "2147973729"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "\"%s\" --child \"%s\"" wide //weight: 30
        $x_20_2 = "%s%08X%08X.exe" ascii //weight: 20
        $x_10_3 = "C:\\windows\\system32\\drivers\\vmmouse.sys" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_AAVR_2147973807_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.AAVR!MTB"
        threat_id = "2147973807"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {49 8b c2 48 f7 e1 48 c1 ea ?? 48 6b c2 ?? 48 2b c8 42 0f b6 04 19 41 30 40 ?? 49 83 e9 01 0f 85 77 ff ff ff}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_AHC_2147974543_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.AHC!MTB"
        threat_id = "2147974543"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = "SelfDelete: write cleanup FAIL err=%lu" ascii //weight: 20
        $x_30_2 = {45 8b c4 8a 44 04 44 32 44 0d ?? 48 8b cb 88 44 24 40 ff 15 ?? ?? ?? ?? 41 03 fc 3b 7c 24 48 72}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_ABAT_2147974691_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.ABAT!MTB"
        threat_id = "2147974691"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 8b c8 4c 2b d0 43 0f b6 14 0a 4d 8d 49 01 44 0f b6 05 ?? ?? ?? ?? 44 32 c2 45 88 41 ff 49 83 ee}  //weight: 5, accuracy: Low
        $x_5_2 = {48 8d 0c 24 48 03 ca 48 ff c2 42 0f b6 04 01 34 9e 88 01 49 3b d1}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_SK_2147975014_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.SK!MTB"
        threat_id = "2147975014"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b c2 48 8d 7f 01 0f b6 4c 05 90 8d 42 01 32 4c 3e ff 41 8b d1 83 f8 20 88 4f ff 0f 42 d0 49 83 e8 01 75 dc}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_PL_2147978895_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.PL!MTB"
        threat_id = "2147978895"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {01 d1 0f b6 c9 8a 04 08 88 44 24 ?? 44 0f b6 44 24 ?? 48 8b 44 24 ?? 48 8b 4c 24 ?? 0f b6 14 08 44 31 c2 88 14 08 48 8b 44 24 ?? 48 83 c0 ?? 48 89 44 24 ?? e9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_B_2147979951_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.B!MTB"
        threat_id = "2147979951"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 00 65 00 c7 05 ?? ?? ?? ?? 6c 00 6c 00 c7 05 ?? ?? ?? ?? 6f 00 00 00}  //weight: 5, accuracy: Low
        $x_5_2 = {43 00 6f 00 c7 05 ?? ?? ?? ?? 6e 00 73 00 c7 05 ?? ?? ?? ?? 6f 00 6c 00 c7 05 ?? ?? ?? ?? 65 00 00 00}  //weight: 5, accuracy: Low
        $x_5_3 = {42 0f b7 0c ?? 66 83 f1 4b 66 89 4c 10 ?? 48 83 c0 02 48 83 f8 ?? 7c e8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_MF_2147980221_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.MF!MTB"
        threat_id = "2147980221"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 01 d0 0f b6 00 83 f0 5a 88 45 ff 48 8b 55 f0 48 8b 45 18 48 01 c2 0f b6 45 ff 88 02 80 7d ff 00 74}  //weight: 5, accuracy: High
        $x_5_2 = {48 01 d0 0f b6 10 48 8b 4d 10 48 8b 45 f8 48 01 c8 83 f2 5a 88 10 48 83 45 f8 01 48 8b 45 f8 48 3b 45 20 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_ValleyRAT_GP_2147980980_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GP!MTB"
        threat_id = "2147980980"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {89 e8 83 e0 0f 0f b6 88 ef 12 40 00 88 cf 01 e9 89 c8 ba 25 49 92 24 f7 e2 80 c7 2f 8b 44 24 18 8a 5c 28 01 30 fb 80 f3 f2 28 fb 89 c8 29 d0 d1 e8 01 d0 c1 e8 02 8d 14 c5 00 00 00 00 29 d0 01 c8 0f b6 d3 89 c1 fe c1 89}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_AF_2147981024_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.AF!MTB"
        threat_id = "2147981024"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 8b c8 33 c8 41 23 cd 33 c8 89 8a ?? ?? ?? ?? 48 8b 52 10 48 85 d2 75}  //weight: 10, accuracy: Low
        $x_6_2 = "Execute '%s';$t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 10)" ascii //weight: 6
        $x_3_3 = "keylog:started" ascii //weight: 3
        $x_1_4 = "browser:clearpasswords" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_AMX_2147981144_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.AMX!MTB"
        threat_id = "2147981144"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 38 4c 8d 0c 5b 4e 8d 0c 4b 4d 8d 49 0d 45 31 c1 41 31 d1 44 88 0c 1e}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_GE_2147982175_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GE!MTB"
        threat_id = "2147982175"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = {70 00 31 00 3a 00 00 00 6f 00 31 00 3a 00 00 00 74 00 31 00 3a 00 00 00 43 00 6f 00 6e 00 73 00 6f 00 6c 00 65 00 5c 00 31 00 00 00 00 00 00 00 43 00 6f 00 6e 00 73 00 6f 00 6c 00 65 00 00 00 49 00 70 00 44 00 61 00 74 00 65 00 73 00 70 00 65 00 63 00 69 00 61 00 6c}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_GF_2147982241_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GF!MTB"
        threat_id = "2147982241"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = {80 79 fe 63 75 29 80 79 ff 6f 75 23 80 39 64 75 1e 80 79 01 65 75 18 80 79 02 6d 75 12 80 79 03 61 75 0c 80 79 04 72 75 06 80 79 05 6b 74 0c 42 41 81 fa 08 52}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_GG_2147982259_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GG!MTB"
        threat_id = "2147982259"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = {43 00 6f 00 6e 00 73 00 6f 00 6c 00 65 00 00 00 49 00 70 00 44 00 61 00 74 00 65 00 00 00 00 00 66 00 7a 00 3a 00 00 00 74 00 33 00 3a 00 00 00 6f 00 33 00 3a 00 00 00 70 00 33 00 3a 00 00 00 62 00 62 00 3a 00 00 00 6f 00 32 00 3a 00 00 00 74 00 32 00 3a 00 00 00 53 00 32 00 3a 00 00 00 62 00 7a 00 3a 00 00 00 41 00 31 00 3a 00 00 00 6f 00 31 00 3a 00 00 00 74 00 31}  //weight: 7, accuracy: High
        $x_7_2 = {43 00 6f 00 6e 00 73 00 6f 00 6c 00 65 00 00 00 49 00 70 00 44 00 61 00 74 00 65 00 00 00 00 00 49 00 70 00 44 00 61 00 74 00 65 00 00 00 00 00 41 00 31 00 3a 00 00 00 6f 00 31 00 3a 00 00 00 74 00 31 00 3a 00 00 00 53 00 32 00 3a 00 00 00 6f 00 32 00 3a 00 00 00 74 00 32 00 3a 00 00 00 70 00 33 00 3a 00 00 00 6f 00 33 00 3a 00 00 00 74 00 33}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_ValleyRAT_GH_2147982260_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GH!MTB"
        threat_id = "2147982260"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {48 8d bc 24 ?? ?? ?? ?? b9 ?? 00 00 00 f3 a4 31 c9 48 83 f9 01 74 0d 80 b4 0c 00 ?? 48 ff c1 eb ed}  //weight: 7, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_GI_2147982396_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GI!MTB"
        threat_id = "2147982396"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {48 89 44 24 28 45 33 c9 33 d2 89 44 24 20 33 c9 ff 15 ?? ?? 01 00 48 8b c8 48 89 05 ?? ?? 02 00 ba ff ff ff ff ff 15 ?? ?? 01 00 b8 01 00 00 00 48 83 c4 38}  //weight: 7, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_GJ_2147982400_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GJ!MTB"
        threat_id = "2147982400"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "codemark" ascii //weight: 4
        $x_3_2 = "xiugaishiyong" ascii //weight: 3
        $x_3_3 = {64 00 62 00 7c 00 30 00 3a 00 6c 00 6b 00 7c 00 30 00 3a 00 68 00 73 00 7c 00 30 00 3a 00 6c 00 64 00 7c 00 30 00 3a 00 6c 00 6c 00 7c 00 30 00 3a 00 68 00 62 00 7c 00 30}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 1 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ValleyRAT_GL_2147982789_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GL!MTB"
        threat_id = "2147982789"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "D:\\a\\_work\\1\\s\\src\\vctools\\VC7Libs\\Ship\\ATLMFC\\Src\\MFC\\MSEdgeWebView\\Release\\MSEdgeWebView.pdb" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_CG_2147982926_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.CG!MTB"
        threat_id = "2147982926"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 00 30 00 6e 00 66 00 53 00 64 00 39 00 4a 00 33 00 30 00 6e 00 66 00 53 00 64 00 39 00 4a 00 33 00 30 00 6e 00 66 00 53 00 64 00 39 00 4a 00 33 00 30 00 6e 00 66 00 53 00 64 00 39 00 4a}  //weight: 5, accuracy: High
        $x_2_2 = "[+] Shellcode" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_DG_2147983079_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.DG!MTB"
        threat_id = "2147983079"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = {70 6c 75 67 6d 61 72 6b 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 69 00 61 00 6d 00 61 00 73 00 62 00 63 00 78 00 2e 00 61 00 73 00 75 00 73 00 63 00 6f 00 6d 00 6d 00 2e 00 63 00 6f 00 6d}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_EG_2147983595_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.EG!MTB"
        threat_id = "2147983595"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {63 00 75 00 72 00 6c 00 2e 00 65 00 78 00 65 00 00 00 2d 00 4c 00 20 00 2d 00 73 00 20 00 2d 00 6f 00 00 00 00 00 22 00 25 00 73 00 5c 00 63 00 75 00 72 00 6c 00 2e 00 65 00 78 00 65 00 22 00 20 00 25 00 73 00 20 00 22 00 25 00 73 00 22 00 20 00 22 00 25 00 73 00 22 00 00 00 00 00 5c 00 62 00 69 00 74 00 73 00 61 00 64 00 6d 00 69 00 6e 00 2e 00 65 00 78 00 65}  //weight: 3, accuracy: High
        $x_2_2 = {22 00 25 00 73 00 5c 00 63 00 65 00 72 00 74 00 75 00 74 00 69 00 6c 00 2e 00 65 00 78 00 65 00 22 00 20 00 2d 00 75 00 72 00 6c 00 63 00 61 00 63 00 68 00 65 00 20 00 2d 00 73 00 70 00 6c 00 69 00 74 00 20 00 2d 00 66}  //weight: 2, accuracy: High
        $x_1_3 = {2f 00 6e 00 6f 00 72 00 65 00 73 00 74 00 61 00 72 00 74 00 00 00 00 00 25 00 73 00 25 00 75 00 2e 00 63 00 6d 00 64 00 00 00 00 00 25 00 73 00 5c 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65}  //weight: 1, accuracy: High
        $x_1_4 = "Microsoft.VC80.ATL.manifest\\Release\\Microsoft.VC80.ATL.manifest.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_FG_2147983596_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.FG!MTB"
        threat_id = "2147983596"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {49 6e 76 6f 6b 65 4d 61 69 6e 56 69 61 43 52 54 00 22 4d 61 69 6e 20 49 6e 76 6f 6b 65 64 2e 22 00 02 46 69 6c 65 4e 61 6d 65}  //weight: 5, accuracy: High
        $x_2_2 = "Microsoft.VC80.ATL.manifest\\Release\\Microsoft.VC80.ATL.manifest.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_HG_2147983597_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.HG!MTB"
        threat_id = "2147983597"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "F:\\dd\\vctools\\vc7libs\\ship\\atlmfc\\src\\mfc\\Microsoft.VC80.ATL.manifest\\Release\\Microsoft.VC80.ATL.manifest.pdb" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_HG_2147983597_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.HG!MTB"
        threat_id = "2147983597"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {49 6e 76 6f 6b 65 4d 61 69 6e 56 69 61 43 52 54 00 22 4d 61 69 6e 20 49 6e 76 6f 6b 65 64 2e 22 00 02 46 69 6c 65 4e 61 6d 65}  //weight: 4, accuracy: High
        $x_3_2 = "src\\vctools\\VC7Libs\\Ship\\ATLMFC\\NvDriverDiagnostics\\Release\\NvDriverDiagnostics.pdb" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_KG_2147984027_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.KG!MTB"
        threat_id = "2147984027"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {48 83 f8 46 74 0e 80 b4 04 ?? ?? 00 00 ?? 48 83 c0 02 eb ec}  //weight: 7, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_KG_2147984027_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.KG!MTB"
        threat_id = "2147984027"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "vctools\\vc7libs\\ship\\atlmfc\\privacy-sandbox-attestations\\Release\\privacy-sandbox-attestations.pdb" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_SL_2147984089_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.SL!MTB"
        threat_id = "2147984089"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "AntiVirusDisableNotify" ascii //weight: 1
        $x_1_2 = "\\System_Module.drv" ascii //weight: 1
        $x_1_3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments" ascii //weight: 1
        $x_1_4 = "UacDisableNotify" ascii //weight: 1
        $x_1_5 = "[WARN]" ascii //weight: 1
        $x_1_6 = "ActionCenter_UACDisable" ascii //weight: 1
        $x_1_7 = "Driver started successfully" ascii //weight: 1
        $x_1_8 = "FirewallDisableNotify" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_SR_2147984148_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.SR!MTB"
        threat_id = "2147984148"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\System_Module.drv" ascii //weight: 2
        $x_1_2 = "T3ZlclN5c3RlbURydl9WOA==" ascii //weight: 1
        $x_1_3 = "ezNFNUZDN0Y5LTlBNTEtNDM2Ny05MDYzLUExMjAyNDRGQkVDN30=" ascii //weight: 1
        $x_1_4 = "ezZFREQ2RDc0LUMwMDctNEU3NS1CNzZBLUU1NzQwOTk1RTI0Q30=" ascii //weight: 1
        $x_1_5 = "RWxldmF0aW9uOkFkbWluaXN0cmF0b3IhbmV3Og==" ascii //weight: 1
        $x_1_6 = "[+] Shellcode" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRAT_GU_2147984954_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRAT.GU!MTB"
        threat_id = "2147984954"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {46 0f b6 0c 01 45 89 ca 41 c1 ea 04 45 8a 14 02 46 88 14 42 41 83 e1 0f 45 8a 0c 01 46 88 4c 42 01 49 ff c0 49 83 f8 08}  //weight: 5, accuracy: High
        $x_5_2 = {44 0f b6 4c 10 03 45 89 ca 41 c1 e2 10 44 0f b6 5c 10 04 41 c1 e3 08 0f b6 74 10 05 41 8d 3c 33 45 09 d3 41 c1 e9 02 47 8a 0c 01 44 88 49 fd 41 c1 eb 0c 41 83 e3 3f 47 8a 0c 03 44 88 49 fe c1 ef 06 83 e7 3f 46 8a 0c 07 44 88 49 ff 83 e6 3f 46 8a 0c 06 44 88 09 48 83 c1 04 48 83 c0 03 48 83 f8 22}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

