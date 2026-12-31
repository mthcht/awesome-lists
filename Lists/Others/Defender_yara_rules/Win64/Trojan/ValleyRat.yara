rule Trojan_Win64_ValleyRat_ASD_2147929877_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.ASD!MTB"
        threat_id = "2147929877"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {2b c8 b8 cd cc cc cc 41 f7 e2 80 c1 36 49 8d 43 01 41 30 4c 38 ff 45 33 db c1 ea 03 41 ff c2 8d 0c 92 03 c9 44 3b c9 4c 0f 45 d8}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_CZ_2147940457_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.CZ!MTB"
        threat_id = "2147940457"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 8b c8 33 d2 49 8b c1 49 f7 70 10 8a 04 0a 43 30 04 19 49 ff c1 4d 3b ca 72 d9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_RY_2147942017_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.RY!MTB"
        threat_id = "2147942017"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8a 14 0f 48 63 6c 24 ?? 48 69 dd ?? ?? ?? ?? 48 89 de 48 c1 ee ?? 48 c1 eb 20 01 f3 01 db 8d 1c 5b 29 dd 48 63 ed 32 94 2c ?? ?? ?? ?? 88 14 0f 8b 4c 24 ?? 83 c1 01 e9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_ETL_2147944051_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.ETL!MTB"
        threat_id = "2147944051"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 8b c0 4d 8d 49 01 99 41 ff c0 f7 f9 48 63 c2 0f b6 44 04 38 43 32 44 11 ff 42 88 84 0c 1f 05 00 00 41 81 f8 d8 08 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AVER_2147945541_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AVER!MTB"
        threat_id = "2147945541"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 d2 48 8b 44 24 20 b9 ?? ?? ?? ?? 48 f7 f1 48 8b c2 48 8d 0d ?? ?? ?? ?? 0f b6 04 01 48 8b 4c 24 28 0f be 09 33 c8 8b c1 48 8b 4c 24 28 88 01}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_PSG_2147947413_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.PSG!MTB"
        threat_id = "2147947413"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 51 49 b9 3e b8 21 7f b3 89 2c a8 9c 41 c0 e1 14}  //weight: 5, accuracy: High
        $x_2_2 = {43 00 6f 00 6d 00 70 00 61 00 6e 00 79 00 4e 00 61 00 6d 00 65 00 ?? ?? ?? ?? 51 00 75 00 61 00 6c 00 63 00 6f 00 6d 00 6d 00}  //weight: 2, accuracy: Low
        $x_2_3 = {43 6f 6d 70 61 6e 79 4e 61 6d 65 ?? ?? ?? ?? 51 75 61 6c 63 6f 6d 6d}  //weight: 2, accuracy: Low
        $x_1_4 = {4f 00 72 00 69 00 67 00 69 00 6e 00 61 00 6c 00 46 00 69 00 6c 00 65 00 6e 00 61 00 6d 00 65 00 ?? ?? 44 00 61 00 74 00 61 00 42 00 61 00 73 00 65 00 2e 00 64 00 6c 00 6c 00}  //weight: 1, accuracy: Low
        $x_1_5 = {4f 72 69 67 69 6e 61 6c 46 69 6c 65 6e 61 6d 65 ?? ?? 44 61 74 61 42 61 73 65 2e 64 6c 6c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 2 of ($x_1_*))) or
            ((1 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ValleyRat_TRK_2147950690_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.TRK!MTB"
        threat_id = "2147950690"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.runService" ascii //weight: 1
        $x_1_2 = "main.decryptShellcode" ascii //weight: 1
        $x_1_3 = "main.installSelf" ascii //weight: 1
        $x_1_4 = "main.loadAndExecute" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_CD_2147951223_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.CD!MTB"
        threat_id = "2147951223"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = "Virt" ascii //weight: 2
        $x_2_2 = {75 61 6c 41 c7 44 24 ?? 6c 6c 6f 63}  //weight: 2, accuracy: Low
        $x_3_3 = {ff d0 48 8b d8 48 85 c0 e9 ?? ?? ?? ?? 0f 84 20 00 00 00 41 b8 44 1d 02 00 66 ba 05 96 48 8d 15 ?? ?? ?? ?? 48 8b c8 e9 00 00 00 00 e8 ?? ?? ?? ?? ff d3 2b c0}  //weight: 3, accuracy: Low
        $x_2_4 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_BRS_2147951528_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.BRS!MTB"
        threat_id = "2147951528"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 30 14 0e 48 83 c6 01 48 39 f2 75 f3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AVYR_2147953089_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AVYR!MTB"
        threat_id = "2147953089"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 01 c0 ff d0 48 8b 54 24 58 48 8b 8c 24 48 05 00 00 48 8b 05 81 1d 01 00 48 01 d0 31 d2 ff d0 48 8b 54 24 58 48 8b 8c 24 50 05 00 00 48 8b 05 96 1d 01 00 48 01 d0 ff d0 48 8b 54 24 58}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_GVC_2147956531_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.GVC!MTB"
        threat_id = "2147956531"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 14 02 48 8b 44 24 60 88 54 04 53 48 ff c0 48 83 f8 05 7d 1d 48 89 44 24 60 b8 3e 00 00 00}  //weight: 2, accuracy: High
        $x_1_2 = "main.ChaCha20Decrypt" ascii //weight: 1
        $x_1_3 = "ChaCha20Encrypted.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_GVD_2147957684_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.GVD!MTB"
        threat_id = "2147957684"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 45 e0 0f b6 84 05 d0 fe ff ff 88 84 3d d0 fe ff ff 8b 45 e0 88 8c 05 d0 fe ff ff 0f b6 84 3d d0 fe ff ff 03 c2 8b 55 d8 0f b6 c0 0f b6 84 05 d0 fe ff ff 30 04 16 42 8b 4d e8 8b c1 8b 75 e4 2b c6 3b d0 89 55 d8 8b 45 e0 72 89}  //weight: 1, accuracy: High
        $x_1_2 = ".com/2026/nancheng858.bin" ascii //weight: 1
        $x_1_3 = "TestKey123" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_PI_2147961039_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.PI!MTB"
        threat_id = "2147961039"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "kiai360.bat" ascii //weight: 1
        $x_1_2 = "ZhiMaUpdate.dll" ascii //weight: 1
        $x_1_3 = "RedTeamKey123456" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAG_2147961044_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAG!MTB"
        threat_id = "2147961044"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 44 24 30 8b 0c 24 48 8b 54 24 20 0f b6 0c 0a 33 c8 8b c1 8b 0c 24 48 8b 54 24 20 88 04 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AD_2147961499_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AD!MTB"
        threat_id = "2147961499"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 3c 37 41 31 f9 46 88 0c 00 49 8d 50 01 48 39 d3 7e 1a 48 89 d7 48 83 e2 f8 49 89 f8 48 29 d7 45 0f b6 0c 00 48 83 ff 08}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AD_2147961499_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AD!MTB"
        threat_id = "2147961499"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "schtasksbinPath=Programs//nologoGoStringunlinkatopenfdatFullPathn" ascii //weight: 1
        $x_1_2 = "main.setupAutoStart" ascii //weight: 1
        $x_1_3 = "main.setHidden" ascii //weight: 1
        $x_1_4 = "main.addScheduledTask" ascii //weight: 1
        $x_1_5 = "main.addRunOnce" ascii //weight: 1
        $x_1_6 = "main.addWinlogon" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AR_2147962925_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AR!AMTB"
        threat_id = "2147962925"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Downloader" ascii //weight: 1
        $x_1_2 = "C:\\Users\\Public\\venwin.lock" ascii //weight: 1
        $x_1_3 = "[CmdHandler] monitor progress started." ascii //weight: 1
        $x_1_4 = "[CmdHandler] USDT hijack started successfully" ascii //weight: 1
        $x_1_5 = "[KeyboardRecord] Failed to enable offline keyboard" ascii //weight: 1
        $x_1_6 = "EnableOfflineKeyboard" ascii //weight: 1
        $x_1_7 = ".?AVKeyboardRecord@@" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAH_2147963064_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAH!MTB"
        threat_id = "2147963064"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {88 0c 04 02 0c 2c 0f b6 c9 8a 04 0c 42 32 04 07 43 88 04 02}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_XWB_2147964357_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.XWB!MTB"
        threat_id = "2147964357"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "C:\\Users\\Public\\venwin.lock" ascii //weight: 2
        $x_2_2 = "USDT hijack thread" ascii //weight: 2
        $x_1_3 = "\\venSuccess.ini" ascii //weight: 1
        $x_1_4 = "%ProgramData%\\Venlnk" ascii //weight: 1
        $x_1_5 = "BTC target address" ascii //weight: 1
        $x_1_6 = "ETH target address" ascii //weight: 1
        $x_2_7 = "EnableOfflineKeyboard" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_ABD_2147964463_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.ABD!MTB"
        threat_id = "2147964463"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 89 c2 83 e2 07 0f b6 54 14 ?? 41 30 54 05 00 48 83 c0 01 48 39 f0}  //weight: 5, accuracy: Low
        $x_5_2 = {44 30 20 44 30 60 01 48 83 c0 02 49 39 c6}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_ABD_2147964463_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.ABD!MTB"
        threat_id = "2147964463"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 c7 44 24 30 00 00 00 00 48 8d 8c 24 50 02 00 00 c7 44 24 28 80 00 00 00 45 33 c9 ba 00 00 00 40 c7 44 24 20 04 00 00 00 41 b8 01 00 00 00 41 ff d6}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_ABVR_2147964647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.ABVR!MTB"
        threat_id = "2147964647"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {70 6f 77 65 72 73 68 65 6c 6c 20 2d 43 6f 6d 6d 61 6e 64 20 22 49 6e 76 6f 6b 65 2d 57 65 62 52 65 71 75 65 73 74 20 2d 55 72 69 20 68 74 74 70 73 3a 2f 2f 6b 64 64 69 31 32 2e 6f 73 73 2d 61 70 2d 73 6f 75 74 68 65 61 73 74 2d 31 2e 61 6c 69 79 75 6e 63 73 2e 63 6f 6d 2f 75 70 6c 6f 61 64 73 2f 32 30 32 36 30 32 31 35 2f [0-15] 2e 65 78 65 20 2d 4f 75 74 46 69 6c 65 20 27 43 3a 5c 57 69 6e 64 6f 77 73 5c 73 79 73 73 74 65 65 6d 65 2e 65 78 65 27 3b 20 53 74 61 72 74 2d 50 72 6f 63 65 73 73 20 27 43 3a 5c 57 69 6e 64 6f 77 73 5c 73 79 73 73 74 65 65 6d 65 2e 65 78 65 27 22}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AVY_2147966107_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AVY!MTB"
        threat_id = "2147966107"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 84 24 b0 02 00 00 c6 44 24 20 57 c6 44 24 21 73 c6 44 24 22 32 c6 44 24 23 5f c6 44 24 24 33 c6 44 24 25 32 c6 44 24 26 2e c6 44 24 27 64 c6 44 24 28 6c c6 44 24 29 6c c6 44 24 2a 00 48 8d 4c 24 20 ff 94 24}  //weight: 2, accuracy: High
        $x_3_2 = "baidubai" ascii //weight: 3
        $x_4_3 = "111.170.150.47" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AVY_2147966107_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AVY!MTB"
        threat_id = "2147966107"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {33 c0 48 8d 15 5c 18 00 00 48 89 44 24 60 45 33 c9 48 8d 44 24 50 45 33 c0 48 89 44 24 48 33 c9 48 8d 45 a0 48 89 44 24 40 4c 89 74 24 38 4c 89 74 24 30}  //weight: 3, accuracy: High
        $x_2_2 = {4c 8d 8d 60 05 00 00 44 88 30 4c 8d 05 19 17 00 00 ba 04 01 00 00 48 8d 8d b0 0b 00 00 e8 ?? ?? ?? ?? 45 33 c9 c7 44 24 28 04 00 00 00 4c 8d 85 b0 0b 00 00 4c 89 74 24 20 48 8d 15 fe 16 00 00 33 c9}  //weight: 2, accuracy: Low
        $x_1_3 = "JavaLauncher" ascii //weight: 1
        $x_1_4 = "_Log.tmp" ascii //weight: 1
        $x_4_5 = "Microsoft\\Windows\\Start Menu\\Programs\\Startup\\conf1.lnk" wide //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AR_2147967518_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AR!MTB"
        threat_id = "2147967518"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4c 8b c3 0f 1f 40 00 45 30 08 49 ff c0 8b 05 ?? ?? ?? ?? 49 8b c8 48 2b cb 41 80 c1 ?? 48 3b c8 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AR_2147967518_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AR!MTB"
        threat_id = "2147967518"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {43 0f b6 0c 33 48 8d 6d 01 4c 8b 43 10 b8 dd 47 70 1f f7 e1 8b c1 45 8b ca 2b c2 d1 e8 03 c2 c1 e8 08 69 c0 c8 01 00 00 2b c8 b8 cd cc cc cc 41 f7 e2 80 c1 36 49 8d 43 01 41 30 4c 28 ff 45 33 db c1 ea 03 41 ff c2 8d 0c 92 03 c9 44 3b c9 4c 0f 45 d8 44 3b d7 7c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_SPKA_2147968503_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.SPKA!MTB"
        threat_id = "2147968503"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 45 f8 48 01 c8 44 31 c2 88 10 8b 45 28 01 45 20 8b 45 20 3b 45 30 7e}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AX_2147972652_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AX!MTB"
        threat_id = "2147972652"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ZhuDongFangYu.exe" ascii //weight: 1
        $x_1_2 = "Antivirus software conflict" ascii //weight: 1
        $x_1_3 = "HipsDaemon.exe" ascii //weight: 1
        $x_1_4 = "SOFTWARE\\Microsoft\\PolicyManager\\default\\Defender\\AllowBehaviorMonitoring" ascii //weight: 1
        $x_1_5 = "[OK] No sandbox detecte" ascii //weight: 1
        $x_1_6 = "[!!] DEBUGGER DETECTED" ascii //weight: 1
        $x_1_7 = "[ACTION] Hostile environment detected. Aborting" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AAB_2147972884_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AAB!AMTB"
        threat_id = "2147972884"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "%s\\Drivers\\%s.sys" wide //weight: 2
        $x_2_2 = "[KeyboardRecord] Failed to enable offline keyboard" wide //weight: 2
        $x_2_3 = "\\DisplaySessionContainers.log" wide //weight: 2
        $x_2_4 = "shutdown /s /f /t 0" ascii //weight: 2
        $x_2_5 = "%s %s HTTP/%d.%d%s" ascii //weight: 2
        $x_2_6 = ".?AVKeyboardRecord@@" ascii //weight: 2
        $x_2_7 = "GetKeyState" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (6 of ($x*))
}

rule Trojan_Win64_ValleyRat_AAC_2147972885_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AAC!AMTB"
        threat_id = "2147972885"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "$currentUserName = [Environment]::UserName; $principal = New-ScheduledTaskPrincipal -UserId $currentUserName -LogonType" wide //weight: 2
        $x_2_2 = "POWersHElL.exe -NoProfile -Command \"$taskName = 'MicrosoftEdgeUpdateHelpUpdates'; $programPath = '" wide //weight: 2
        $x_2_3 = "POWersHElL.exe -ComMand \"Add-MpPreference -ExclusionPath 'C:\\Windows\\en-US'\"" wide //weight: 2
        $x_2_4 = "\\Windows Update Service.lnk" wide //weight: 2
        $x_2_5 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 2
        $x_2_6 = "C:\\Users\\Public\\Pictures\\Client.exe" wide //weight: 2
        $x_2_7 = "TT5767pcD6GW4txHYtNzP1iwNKdgcGgsJt" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_STA_2147973496_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.STA"
        threat_id = "2147973496"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[STABLE] ExecuteShellcodeGlobal: Entry" ascii //weight: 1
        $x_1_2 = "[SYSTEM] VEH Handler Registered" ascii //weight: 1
        $x_1_3 = "[ADAPT] Spawning Dedicated Execution Thread..." ascii //weight: 1
        $x_1_4 = "[STABLE] Dedicated Thread Active. Jump to Payload" ascii //weight: 1
        $x_1_5 = "[INFO] Execution already guarded. Skipping redundant trigger." ascii //weight: 1
        $x_1_6 = ">>> [ERROR] g_ScAddr is NULL" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_ValleyRat_AAA_2147973530_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AAA!AMTB"
        threat_id = "2147973530"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "[QuickHttpClient] send data failed(ErrorCode=" ascii //weight: 2
        $x_2_2 = "[KeyboardRecord] Failed to disable offline keyboard" ascii //weight: 2
        $x_2_3 = "netsh advfirewall firewall delete rule name=all dir=out remoteport=%s protocol=tcp" wide //weight: 2
        $x_2_4 = "Driver.bin" wide //weight: 2
        $x_2_5 = "\\venSuccess.ini" wide //weight: 2
        $x_2_6 = "%ProgramData%\\Venlnk" wide //weight: 2
        $x_2_7 = "\\DisplaySessionContainers.log" wide //weight: 2
        $x_2_8 = "C:\\Users\\Public\\venwin.lock" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_MCT_2147973555_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.MCT!MTB"
        threat_id = "2147973555"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {53 48 83 ec 20 b9 00 01 00 00 e8 21 1b 00 00 48 89 c1 48 89 c3 e8 06 05 00 00 48 8b 15}  //weight: 1, accuracy: High
        $x_1_2 = {74 6f 53 74 61 72 74 41 6e 64 53 74 6f 70 43 68 72 6f 6e 6f 00 3f 3f 30 4d 58 41 75 74 6f 53 74 61 72 74 41 6e 64 53}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AOXB_2147973588_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AOXB!MTB"
        threat_id = "2147973588"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 89 e1 32 0c 07 88 4d db 44 0f b6 4d db 44 0f b6 55 db 45 0f b6 d2 41 c1 fa 04 41 c1 e1 04 45 09 d1 44 88 4d db 0f b6 55 db f7 d2 88 55 db 88 0c 06 48 83 c0 01 39 c3 7f}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_APXB_2147973589_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.APXB!MTB"
        threat_id = "2147973589"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 45 f8 48 63 d0 48 8b 45 ?? 48 01 d0 0f b6 00 88 45 ?? 0f b6 45 ?? 32 45 ff 88 45 ?? 8b 45 f8 48 63 d0 48 8b 45 ?? 48 01 c2 0f b6 45 ?? 88 02 0f b6 45 ?? 83 e0 01 88 45 ?? 0f b6 45 ?? d1 f8 88 45 ff 80 7d ?? 01 75}  //weight: 5, accuracy: Low
        $x_5_2 = {4b 8d 04 34 89 f1 0f b6 10 48 8b 85 ?? ?? ?? ?? 4c 01 f0 31 d1 88 08 40 0f b6 c6 d1 f8 89 c1 83 f1 8a 83 e6 01 0f 45 c1 41 83 c5 01 31 d0 41 81 fd ?? ?? ?? ?? 89 c6 0f 84}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_ValleyRat_AQXB_2147973590_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AQXB!MTB"
        threat_id = "2147973590"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8d 14 40 48 63 c8 ff c0 80 f2 b8 83 f8 15 89 94 8d ?? ?? ?? ?? 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_NGT_2147973618_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.NGT!MTB"
        threat_id = "2147973618"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 45 f8 8b 4d e4 8b 55 fc 03 14 81 89 55 dc ff 75 e0 ff 75 dc e8 ?? ?? ?? ?? 59 59 85 c0 ?? ?? 8b 45 f8 8b 4d d8 0f b7 04 41 8b 4d d4 8b 55 fc 03 14 81 8b c2}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_BAA_2147973695_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.BAA!MTB"
        threat_id = "2147973695"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 2b e0 48 8b 05 ?? ?? ?? ?? 48 33 c4 48 89 85 50 13 00 00 48 8b d9 33 d2 41 b8 f0 13 00 00 48 8d 4c 24 60 e8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_MRT_2147974734_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.MRT!MTB"
        threat_id = "2147974734"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 80 30 c7 4d 8d 40 01 49 83 e9 01 75 f2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_GVA_2147974794_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.GVA!MTB"
        threat_id = "2147974794"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {ff 15 7a 10 02 00 48 8b d8 48 83 f8 ff 0f 84 ac 00 00 00 33 d2 c7 44 24 50 38 02 00 00 41 b8 34 02 00 00 48 8d 4c 24 54 e8 63 f8 01 00 48 8d 54 24 50 48 8b cb ff 15 55 0f 02 00 85 c0 74 2e 90 48 8d 15 49 e3 02 00 48 8d 4c 24 7c e8 6f bd 00 00 85 c0 74 14 48 8d 54 24 50 48 8b cb ff 15 15 10 02 00 85 c0 75 d9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_MK_2147975241_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.MK!MTB"
        threat_id = "2147975241"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 42 01 48 8d 52 fe 42 0f b6 4c 05 a0 42 88 44 05 a0 88 4a 03 0f b6 42 02 42 0f b6 4c 05 a1 42 88 44 05 a1 49 83 c0 02 88 4a 02 49 81 f8 80}  //weight: 20, accuracy: High
        $x_15_2 = "/create /tn \"CacheTask\" /tr \"\"%s\"\" /sc onlogon /rl highest /f" wide //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_ARAF_2147975776_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.ARAF!MTB"
        threat_id = "2147975776"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {55 8b ec 83 ec 0c 8b 45 08 89 45 fc 8b 4d fc 8b 55 08 03 51 3c 89 55 f8 6a 40 68 00 30 00 00 8b 45 f8 8b 48 50 51 6a 00 ff}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_MKA_2147975997_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.MKA!MTB"
        threat_id = "2147975997"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b7 0c 38 66 83 f1 4b 66 89 4c 10 10 48 83 c0 02 48 83 f8 0a}  //weight: 20, accuracy: High
        $x_15_2 = {48 8d 42 ff 48 8b d0 0f b6 08 80 f9 20}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AUYB_2147976139_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AUYB!MTB"
        threat_id = "2147976139"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {43 0f b6 0c 33 48 8d 6d 01 4c 8b 43 10 b8 dd 47 70 1f f7 e1 8b c1 45 8b ca 2b c2 d1 e8 03 c2 c1 e8 08 69 c0 c8 01 00 00 2b c8 b8 cd cc cc cc 41 f7 e2 80 c1 36 49 8d 43 01 41 30 4c 28 ff 45 33 db c1 ea 03 41 ff c2 8d 0c 92 03 c9 44 3b c9 4c 0f 45 d8 44 3b d7 7c}  //weight: 5, accuracy: High
        $x_1_2 = "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_3 = "Telegram" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AVYB_2147976140_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AVYB!MTB"
        threat_id = "2147976140"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ff c2 4c 63 c2 46 0f b6 14 04 42 8d 04 13 25 ff 00 00 80 7d ?? ff c8 0d 00 ff ff ff ff c0 48 63 d8 0f b6 04 1c 42 88 04 04 44 88 14 1c 42 0f b6 0c 04 41 03 ca 81 e1 ff 00 00 80 7d ?? ff c9 81 c9 00 ff ff ff ff c1 0f b6 c1 49 ff c1 0f b6 0c 04 41 30 49 ff 49 ff cb 75}  //weight: 5, accuracy: Low
        $x_1_2 = "\\DisplaySessionContainers.log" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AJB_2147976154_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AJB!MTB"
        threat_id = "2147976154"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {2b ca 41 f7 e2 80 c1 ?? 43 30 0c 03 c1 ea ?? 8d 0c 92 03 c9 44 3b d1 4d 0f 44 cd 41 ff c2 49 ff c3 44 3b d7}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AWYB_2147976240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AWYB!MTB"
        threat_id = "2147976240"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 0c 2f 4d 8d 5b 01 4d 8b 06 b8 dd 47 70 1f f7 e1 8b c1 45 8b ca 2b c2 d1 e8 03 c2 c1 e8 08 69 c0 c8 01 00 00 2b c8 b8 cd cc cc cc 41 f7 e2 80 c1 36 48 8d 47 01 43 30 4c 18 ff 33 ff c1 ea 03 41 ff c2 8d 0c 92 03 c9 44 3b c9 48 0f 45 f8 44 3b d6 7c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_MKB_2147976532_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.MKB!MTB"
        threat_id = "2147976532"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {43 0f b6 0c 02 4d 8d 40 01 0f b6 ?? ?? ?? ?? ?? 32 d1 41 88 50 ff 49 83 e9 01}  //weight: 20, accuracy: Low
        $x_15_2 = {0f b6 84 19 ?? ?? 00 00 34 ?? 88 44 0c 70 48 ff c1 48 83 f9 09}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AC_2147976632_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AC!MTB"
        threat_id = "2147976632"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {0f b7 44 0c 50 ba ?? ?? ?? ?? 66 33 c2 66 89 44 0c 68 48 83 c1 ?? 48 83 f9 14 7c}  //weight: 11, accuracy: Low
        $x_9_2 = {8a 44 15 d0 34 66 0f b6 c8 48 8d 05 ?? ?? ?? ?? 66 89 0c 50 48 ff c2 48 83 fa}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AC_2147976632_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AC!MTB"
        threat_id = "2147976632"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {4c 89 c8 49 01 f9 4c 31 e0 48 0f af c5 48 01 f8 48 c1 e8 ?? 41 30 00 49 83 c0 ?? 49 39 c8 75}  //weight: 11, accuracy: Low
        $x_9_2 = {4c 89 c0 4d 01 c8 48 31 f8 49 0f af c3 4c 01 c8 48 c1 e8 ?? 30 02 48 83 c2 ?? 48 39 d1 75}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AC_2147976632_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AC!MTB"
        threat_id = "2147976632"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4c 8b 54 24 60 43 0f b6 0c 13 4c 8b 43 10 b8 ef 23 b8 8f 49 ff c3 f7 e9 03 d1 c1 fa 08 8b c2 c1 e8 1f 03 d0 b8 67 66 66 66 69 d2 c8 01 00 00 2b ca f7 ef 80 c1 36 43 30 0c 01 c1 fa 02 8b cf 8b c2 c1 e8 1f 03 d0 8d 04 92 03 c0 2b c8 f7 d9 48 1b c0 ff c7 49 ff c1 4c 23 d8 3b fe 7c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AK_2147976972_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AK!MTB"
        threat_id = "2147976972"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 8a cf 32 0c 13 48 8b 45 c7 88 0c 10 48 ff c2 48 3b d7 72}  //weight: 5, accuracy: High
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_3 = "Failed to write shellcode to file" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_ES_2147977057_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.ES!MTB"
        threat_id = "2147977057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {44 0f b6 d8 0f b6 c0 48 01 e8 8a 10 42 8d 0c 12 44 0f b6 d1 0f b6 c9 8a 5c 0d ?? 88 18 88 54 0d ?? 02 10 49 8b 0c 24 0f b6 d2 8a 44 15 ?? 43 32 04 01 42 88 04 01 49 ff c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_GO_2147977058_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.GO!MTB"
        threat_id = "2147977058"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f 11 7c 24 38 48 8d 15 96 00 00 00 48 89 54 24 38 48 89 44 24 40 48 8d 54 24 38 48 89 54 24 50 c6 44 24 2f 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AM_2147977069_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AM!MTB"
        threat_id = "2147977069"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "failed to to lock creation mutex" ascii //weight: 1
        $x_1_2 = "failed to to lock cleanup mutex" ascii //weight: 1
        $x_1_3 = "SOFTWARE\\Microsoft\\Hyper-V" ascii //weight: 1
        $x_1_4 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Virtualization" ascii //weight: 1
        $x_1_5 = "SOFTWARE\\Microsoft\\PowerShell\\" ascii //weight: 1
        $x_1_6 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall" ascii //weight: 1
        $x_1_7 = "virtual" ascii //weight: 1
        $x_1_8 = "vmware" ascii //weight: 1
        $x_1_9 = "hyper-v" ascii //weight: 1
        $x_1_10 = "*[System[EventID=" ascii //weight: 1
        $x_1_11 = "Event/EventData/Data[@Name='LogonType']" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_DR_2147977137_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.DR!MTB"
        threat_id = "2147977137"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_2 = "OneDriveUpdateServers" ascii //weight: 1
        $x_1_3 = "XorEncrypted.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAJ_2147977563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAJ!MTB"
        threat_id = "2147977563"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b6 c0 44 33 c0 41 ba 08 00 00 00 41 8b c0 41 8b c8 24 01 f6 d8 1b d2 d1 e9 81 e2 ?? ?? ?? ?? 44 8b c2 44 33 c1 49 83 ea 01}  //weight: 2, accuracy: Low
        $x_10_2 = {48 8d 4c 24 ?? 49 03 c8 49 ff c0 8a 04 0a 34 ?? 88 01 4d 3b c1 7c}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAJ_2147977563_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAJ!MTB"
        threat_id = "2147977563"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "cef_translator_test_ref_ptr_library_create" ascii //weight: 3
        $x_3_2 = {5c 00 4f 00 70 00 65 00 6e 00 72 00 61 00 56 00 50 00 4e}  //weight: 3, accuracy: High
        $x_3_3 = "TVRjd0xqWXlMakV6TUM0ME53PT0=" ascii //weight: 3
        $x_3_4 = "\\GhostSystemDriver" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_CH_2147977737_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.CH!MTB"
        threat_id = "2147977737"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "DEBUGGER DETECTED" ascii //weight: 2
        $x_2_2 = "SANDBOX DETECTED" ascii //weight: 2
        $x_2_3 = "Hostile environment detected. Aborting." ascii //weight: 2
        $x_2_4 = "Windows Defender\\Real-Time Protection" ascii //weight: 2
        $x_2_5 = "Running Anti-Debug checks" ascii //weight: 2
        $x_2_6 = "x64dbg" ascii //weight: 2
        $x_2_7 = "OLLYDBG" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AB_2147977951_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AB!MTB"
        threat_id = "2147977951"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 89 d1 48 ff c2 83 e1 1f 41 8a 0c 08 30 08 48 ff c0 48 81 fa}  //weight: 5, accuracy: High
        $x_5_2 = {49 89 da 39 c3 ?? ?? 4c 8b 19 8a 51 ?? 45 8a 4c 43 ?? 41 31 d1 41 32 14 43 41 c1 e1 ?? 0f b6 d2 44 09 ca 66 41 89 14 40 48 ff c0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AT_2147978000_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AT!MTB"
        threat_id = "2147978000"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 0f b6 c8 b0 ?? 41 8b d4 80 e1 ?? 4d 8d 49 01 41 f6 e8 c0 e1 ?? 49 ff c0 d3 ea 32 d0 41 88 51 ?? 48 ff cf 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AT_2147978000_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AT!MTB"
        threat_id = "2147978000"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "agent: pid=%lu session=%lu system=%lu exe=%S temp=%S" ascii //weight: 1
        $x_1_2 = "main: service ctx=%d (2=scm-handled 1=not-service 0=error) cmdline" ascii //weight: 1
        $x_1_3 = "idle forever" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_BK_2147978052_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.BK!MTB"
        threat_id = "2147978052"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 44 24 30 ff c0 89 44 24 30 83 7c 24 30 05 7d ?? 8b 44 24 28 c1 e0 03 8b 4c 24 28 c1 e9 1d 0b c1 89 44 24 28 8b 44 24 28 35 55 55 55 55 89 44 24 28 6b 44 24 30 07 99 b9 0d 00 00 00 f7 f9 8b c2 8b 4c 24 34 03 c8 8b c1 89 44 24 34 eb}  //weight: 5, accuracy: Low
        $x_1_2 = "VirtualBox" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_BL_2147978053_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.BL!MTB"
        threat_id = "2147978053"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 8b 4b 10 b0 07 49 ff c0 43 f6 6c 18 ff 04 1f 41 32 04 0a 34 77 41 88 04 0a b8 cd cc cc cc 41 f7 e1 c1 ea 03 8d 0c 92 03 c9 44 3b c9 4d 0f 44 c7 41 ff c1 49 ff c2 44 3b cf 7c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_BM_2147978157_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.BM!MTB"
        threat_id = "2147978157"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 d0 44 8b c2 0f b6 0c 14 42 8d 04 09 44 0f b6 c8 42 8a 04 0c 88 04 14 42 88 0c 0c 0f b6 04 14 03 c1 0f b6 c0 8a 0c 04 30 0f 48 ff c7 48 83 eb 01 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_DA_2147978424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.DA!MTB"
        threat_id = "2147978424"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {b5 4c aa 6b a5 b4 b6 7d aa 41 b0 c8 b1 b1 a8 ee ba de b2 7a be b9 a1 41 bf f9 bb 7e bd 58 a1 47 00 00 00 00 00 00 00 00 b5 4c aa 6b b0 b1 a5 ce aa 41 b0 c8 a1 41 bf f9 bb 7e bd 58 a1 47 00 00 aa 41 b0 c8 a4 77 b8 67 a4 a3 ac 4f b9 42 a6 e6 aa ac ba 41 a1 43 00 00 b5 4c aa 6b a5 b4 b6 7d aa 41 b0 c8 b1 b1 a8 ee ba de b2 7a be b9 a1 41 bf f9 bb 7e bd 58 a1 47}  //weight: 10, accuracy: High
        $x_10_2 = {b5 4c aa 6b a5 b4 b6 7d aa 41 b0 c8 b1 b1 a8 ee ba de b2 7a be b9 a1 41 bf f9 bb 7e bd 58 a1 47 00 00 00 00 00 00 00 00 b5 4c aa 6b a5 b4 b6 7d aa 41 b0 c8 b1 b1 a8 ee ba de b2 7a be b9 a1 41 bf f9 bb 7e bd 58 a1 47 00 00 00 00 00 00 00 00 b5 4c aa 6b a5 b4 b6 7d aa 41 b0 c8 a1 41 bf f9 bb 7e bd}  //weight: 10, accuracy: High
        $x_10_3 = {b5 4c aa 6b a5 b4 b6 7d aa 41 b0 c8 a1 41 bf f9 bb 7e bd 58 a1 47 00 00 b5 4c aa 6b c0 f2 a8 fa b3 5d b3 c6 ab 48 ae a7 b6 b0 a1 41 bf f9 bb 7e bd 58 a1 47 00 00 00 00 b5 4c aa 6b b1 d2 b0 ca aa 41 b0 c8 a1 41 bf f9 bb 7e bd 58 a1 47 00 00 b5 4c aa 6b a5 b4 b6 7d aa 41 b0 c8 b1 b1 a8 ee ba de b2 7a be b9 a1 41 bf f9 bb 7e bd 58 a1 47}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_ValleyRat_BT_2147978531_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.BT!MTB"
        threat_id = "2147978531"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {43 0f b6 14 03 49 8b c0 83 e0 03 8a ca 32 4c 04 10 41 32 c9 44 0f af cb 43 88 0c 03 41 8a ca 49 ff c0 44 03 ca 41 d3 c1 49 81 f8 00 10 00 00 75}  //weight: 5, accuracy: High
        $x_4_2 = {41 69 c9 b9 79 37 9e 33 4c 24 50 8b c1 35 10 1e 17 0b c1 e0 0d 33 c8 8b c1 35 10 1e 17 0b c1 e8 11 33 c8 81 f1 10 1e 17 0b 69 c9 6b ca eb 85 41 8b d1 8b c1 c1 e8 10 33 c1 30 04 17 41 ff c1 45 3b c8 72}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAI_2147978588_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAI!MTB"
        threat_id = "2147978588"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {33 ff 48 89 45 c7 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 45 33 ff 48 89 45 cf 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 45 33 c9 48 89 45 d7 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 45 33 db 48 89 45 df 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 33 f6 48 89 45 e7}  //weight: 12, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAK_2147978589_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAK!MTB"
        threat_id = "2147978589"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_12_1 = {4d 8b c8 48 2b d3 4a 8d 0c 33 49 2b d6 8a 04 11 30 01 49 03 cd 4d 2b cd}  //weight: 12, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_BY_2147978683_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.BY!MTB"
        threat_id = "2147978683"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 c1 e1 03 d3 e0 31 06 8b 06 8b c8 c1 e1 07 c1 e8 19 0b c8 81 c1 ?? ?? ?? ?? 89 0e 49 8b d5 4c 8b c2 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 f7 ea 48 c1 fa 01 48 8b c2 48 c1 e8 3f 48 03 c2 48 8d 04 80 4c 2b c0 49 8d 40 03 8b d1 8b c8 d3 ea 31 16 49 83 c5 01 49 83 ee 01 4d 85 f6 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAL_2147978699_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAL!MTB"
        threat_id = "2147978699"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 ba f3 d6 18 4b 2c 7a e0 91 48 8b 04 c8 48 33 c2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAN_2147979078_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAN!MTB"
        threat_id = "2147979078"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8d 54 35 00 8d b4 26 00 00 00 00 90 80 30 ?? 83 c0 01 39 c2 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_A_2147979655_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.A!MTB"
        threat_id = "2147979655"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {c1 e8 0d 8b 0c 24 c1 e1 13 0b c1 89 04 24 0f b6 44 24 04 83 f8 61}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_HM_2147980064_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.HM!MTB"
        threat_id = "2147980064"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 84 24 b8 14 00 00 69 00 62 00 c7 84 24 bc 14 00 00 2e 00 64 00 c7 84 24 c0 14 00 00 6c 00 6c 00 66 89 84 24 c4 14 00 00 c7 84 24 c8 14 00 00 6d 00 7a 00 c7 84 24 cc 14 00 00 6c 00 69 00 c7 84 24 d0 14 00 00 62 00 2e 00 c7 84 24 d4 14 00 00 64 00 6c 00 c7 84 24 d8 14 00 00 6c 00 00 00 c7 84 24 98 14 00 00 44 00 75 00 c7 84 24 9c 14 00 00 69 00 4c 00 c7 84 24 a0 14}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_CQ_2147980086_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.CQ!MTB"
        threat_id = "2147980086"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {8b cb 48 8d 52 01 83 e1 ?? b8 ?? ?? ?? ?? c1 e1 ?? ff c3 d3 e8 30 42 ff 3b df 7c}  //weight: 15, accuracy: Low
        $x_15_2 = {0f b6 04 0a 34 ?? 88 44 14 ?? 48 ff c2 48 83 fa}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_CR_2147980131_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.CR!MTB"
        threat_id = "2147980131"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {45 33 db 48 8d 1d ?? ?? ?? ?? 45 33 d2 48 8d 3d ?? ?? ?? ?? 45 33 c9 b8 00 a6 1a 00 49 2b c1 48 83 f8 29 72 ?? 33 d2 0f be 0c 53 8b c1 80 f9 39 7e ?? 83 c0 c9 0f be 4c 53 01 44 8b c1 80 f9 39 7f ?? 41 83 c0 d0 eb ?? 41 83 c0 c9 c0 e0 04 4a 8d 0c 0a 41 0a c0 38 04 39 75 ?? 48 ff c2 48 83 fa 29 72 ?? 49 ff c2 4d 8b d9 49 83 fa 01 0f 87}  //weight: 5, accuracy: Low
        $x_2_2 = {49 ff c1 49 81 f9 00 a6 1a 00 76 ?? 49 83 fa 01 0f 85 ?? ?? ?? ?? b8 00 a6 1a 00 49 2b c3 48 3d 1c 0c 00 00 0f 82 ?? ?? ?? ?? 49 8d 43 29 49 8d 8b 1c 0c 00 00 48 3b c1 73 ?? 0f 1f 84 00 00 00 00 00 80 3c 38 00 0f 85 ?? ?? ?? ?? 48 ff c0 48 3b c1 72 ?? 49 8d 0c 3b 41 b8 1c 0c 00 00 48 8d 15}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_CT_2147980275_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.CT!MTB"
        threat_id = "2147980275"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 8d 40 fe 41 83 e0 0f 45 0f b6 04 10 44 32 44 08 fe 44 88 84 05 ?? ?? ?? ?? 44 8d 40 ff 41 83 e0 0f 45 0f b6 04 10 44 32 44 08 ff 44 88 84 05 ?? ?? ?? ?? 41 89 c0 41 83 e0 0f 45 0f b6 04 10 44 32 04 08 44 88 84 05 ?? ?? ?? ?? 48 83 c0 03 48 83 f8 50 75}  //weight: 5, accuracy: Low
        $x_2_2 = {45 0f b7 34 7a 45 8d 7e bf 45 89 f4 41 83 cc 20 66 41 83 ff 1a 45 0f 43 e6 41 c1 c3 07 45 0f b6 f4 45 31 de 45 0f b7 5c 7a 02 45 8d 7b bf 45 89 dc 41 83 cc 20 66 41 83 ff 1a 45 0f 43 e3 41 c1 c6 07 45 0f b6 dc 45 31 f3 48 83 c7 02 48 39 fb 75}  //weight: 2, accuracy: High
        $x_2_3 = {44 0f b7 14 51 45 8d 5a bf 44 89 d6 83 ce 20 66 41 83 fb 1a 41 0f 43 f2 c1 c0 07 44 0f b6 d6 41 31 c2 0f b7 44 51 02 44 8d 58 bf 89 c6 83 ce 20 66 41 83 fb 1a 0f 43 f0 41 c1 c2 07 40 0f b6 c6 44 31 d0 48 83 c2 02 49 39 d1 75}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YBA_2147980631_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YBA!MTB"
        threat_id = "2147980631"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {27 25 22 56 c7 45 ?? 50 57 56 23 c7 45 ?? 53 20 55 57 8a 44 15 ?? 34 66 0f b6 c8 48 8d 05 8a e0 27 00 66 89 0c 50 48 ff c2 48 83 fa 20 7c}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YBT_2147980632_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YBT!MTB"
        threat_id = "2147980632"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 01 c1 66 41 0f 6f 04 0e 66 41 0f 6f 4c 0e 10 66 0f 6f d7 66 0f df d0 66 0f df c7}  //weight: 5, accuracy: High
        $x_5_2 = {0f b6 06 0a 02 24 01 88 01 49 8b 01 c7 00}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_CY_2147980697_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.CY!MTB"
        threat_id = "2147980697"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {8a 0a 4c 8d 0d ?? ?? ?? ?? 49 8b c0 49 ff c0 83 e0 1f 42 8a 04 08 32 c1 88 02 48 ff c2 49 83 ef 01 75}  //weight: 4, accuracy: Low
        $x_2_2 = {8a 4c 24 20 48 8d 44 24 30 48 03 c2 48 ff c2 41 32 0c 02 88 08 49 3b d1 7c}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAP_2147980788_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAP!MTB"
        threat_id = "2147980788"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {33 c9 80 3c 01 63 75 31 80 7c 01 01 6f 75 2a 80 7c 01 02 64 75 23 80 7c 01 03 65 75 1c 80 7c 01 04 6d 75 15 80 7c 01 05 61 75 0e 80 7c 01 06 72 75 07 80 7c 01 07 6b 74 16}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YAM_2147980789_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YAM!MTB"
        threat_id = "2147980789"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {50 68 78 1f 20 7f 89 44 24 ?? e8 ?? ?? ?? ?? ff 74 24 ?? 89 44 24 ?? 68 62 34 89 5e e8 ?? ?? ?? ?? ff 74 24 ?? 89 44 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_BZ_2147981124_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.BZ!MTB"
        threat_id = "2147981124"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 48 8b 48 18 48 8b 41 10 48 83 c1 10 eb ?? 66 66 66 66 66 66 2e 0f 1f 84 00 00 00 00 00 48 8b 00 48 39 c8 ?? ?? ?? ?? ?? ?? 4c 8b 40 60 4d 85 c0 74 ?? 44 0f b7 50 58 66 45 85 d2 74 ?? 41 0f b7 d2 d1 ea 45 31 c9 66 41 83 fa 02 72 55 83 fa 01 41 89 d1 41 83 d1 00 45 31 d2 0f 1f 00 43 0f b7 3c 50 8d 5f bf 44 8d 5f 20 66 83 fb 1a 44 0f 43 df}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YBB_2147981164_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YBB!MTB"
        threat_id = "2147981164"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {66 45 0f fe e9 66 44 0f eb eb 66 0f 68 ec 66 45 0f eb ec 66 44 0f 6f e5 66 44 0f 69 e4 66 0f 61 ec 66 0f 69 fc 66 0f 72 f7 06}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YBJ_2147981250_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YBJ!MTB"
        threat_id = "2147981250"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {89 4c 24 00 81 d7 00 00 00 00 0a cd 32 d3 0f ab c9 66 0f c1 4c 24 01 d0 ca c1 6c 24 00 99 f6 da 21 4c 24 00 80 d2 8d 41 59 d0 c2 f6 d2 32 da 51 66 c1 74 0c b9 21 66 f7 94}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YBI_2147981459_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YBI!MTB"
        threat_id = "2147981459"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {46 88 84 0c d8 00 00 00 44 02 84 0c d8 00 00 00 45 0f b6 c0 46 8a 84 04 d8 00 00 00 44 30 04 03 48 ff c0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_DM_2147981539_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.DM!MTB"
        threat_id = "2147981539"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8b 06 32 0c 38 48 8b c3 48 83 7b 18 0f 76 ?? 48 8b 03 88 0c 38 48 ff c7 48 3b 7e 10 72}  //weight: 5, accuracy: Low
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_3 = "Failed to write shellcode to file" ascii //weight: 1
        $x_1_4 = "[WARN] CreateEnvironmentBlock:" ascii //weight: 1
        $x_1_5 = "[ERROR] CreateProcessAsUser failed:" ascii //weight: 1
        $x_1_6 = "\\Shell\\Manage\\command" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_TX_2147981690_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.TX!MTB"
        threat_id = "2147981690"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 51 18 48 89 11 4c 63 4a 3c 4c 03 ca 4c 89 49 08 41 0f b7 41 14 4d 8d 41 18 4c 03 c0 4c 89 41 10 41 8b 41 28 48 03 c2 48 89 41 20 48 8b c1}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YBH_2147981865_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YBH!MTB"
        threat_id = "2147981865"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {b9 75 38 00 3e e8 ?? ?? ?? ?? 48 89 c6 48 89 c1 ba 49 bf fb 19 e8 ?? ?? ?? ?? 48 89 c3 48 89 f1 ba 30 e7 88 08 e8}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_RG_2147982013_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.RG!MTB"
        threat_id = "2147982013"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Port3" ascii //weight: 1
        $x_1_2 = "RunCodeTask" ascii //weight: 1
        $x_1_3 = "[+] Shellcode" ascii //weight: 1
        $x_1_4 = "userMonitor" ascii //weight: 1
        $x_1_5 = "ExitProcess" ascii //weight: 1
        $x_1_6 = "DecodePointer" ascii //weight: 1
        $x_2_7 = "SELECT * FROM AntiVirusProduct" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_D_2147982092_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.D!MTB"
        threat_id = "2147982092"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+] Shellcode" ascii //weight: 1
        $x_1_2 = "e0lQQWRkcmVzczJ9" ascii //weight: 1
        $x_1_3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_1_4 = "Kaspersky" ascii //weight: 1
        $x_1_5 = "Bitdefender" ascii //weight: 1
        $x_1_6 = "Defender" ascii //weight: 1
        $x_1_7 = "ESET NOD32 Antivirus" ascii //weight: 1
        $x_1_8 = "RWxldmF0aW9uOkFkbWluaXN0cmF0b3IhbmV3Og==" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_DS_2147982419_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.DS!MTB"
        threat_id = "2147982419"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DiskDump Driver Installing..." ascii //weight: 1
        $x_1_2 = "U2hlbGxfVHJheVduZA==" ascii //weight: 1
        $x_1_3 = "U29mdHdhcmVcXE1pY3Jvc29mdFxcV2luZG93c1xcQ3VycmVudFZlcnNpb25cXFBvbGljaWVzXFxTeXN0ZW0=" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_E_2147982476_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.E!MTB"
        threat_id = "2147982476"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8b 06 32 0c 38 48 8b c3 48 83 7b ?? ?? 76 ?? 48 8b 03 88 0c 38 48 ff c7 48 3b 7e ?? 72}  //weight: 10, accuracy: Low
        $x_1_2 = "[+] Shellcode" ascii //weight: 1
        $x_1_3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_YX_2147982480_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.YX!MTB"
        threat_id = "2147982480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ekrn.exe" ascii //weight: 1
        $x_1_2 = "RunCodeTask" ascii //weight: 1
        $x_1_3 = "MSDRIVER1005" ascii //weight: 1
        $x_1_4 = "EraseCode.dat" ascii //weight: 1
        $x_1_5 = "dXNlck1vbml0b3I6ODE3" ascii //weight: 1
        $x_1_6 = "SVA6MjAyLjYxLjE1Ny4zMw==" ascii //weight: 1
        $x_1_7 = "UG9ydDE6MjEzNTc=" ascii //weight: 1
        $x_1_8 = "RemoteController_Inbound_Rule" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_K_2147982728_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.K!MTB"
        threat_id = "2147982728"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "userMonitor" ascii //weight: 1
        $x_1_2 = "Port1" ascii //weight: 1
        $x_1_3 = "Group" ascii //weight: 1
        $x_1_4 = "[+] Shellcode" ascii //weight: 1
        $x_1_5 = "ExitProcess" ascii //weight: 1
        $x_1_6 = "ExitThread" ascii //weight: 1
        $x_1_7 = "CheckRemoteDebuggerPresent" ascii //weight: 1
        $x_1_8 = "protocol.cfg" ascii //weight: 1
        $x_2_9 = "RunCodeTask" ascii //weight: 2
        $x_1_10 = "Virtual_Windows" ascii //weight: 1
        $x_1_11 = "Process32NextW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_GB_2147982960_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.GB!MTB"
        threat_id = "2147982960"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 48 8b f9 48 85 c0 0f 84 9b 00 00 00 48 8b 50 18 48 85 d2 0f 84 8e 00 00 00 48 8b 42 10 48 8d 5a 10 48 3b c3 0f 84 7d 00 00 00 48 bd 25 23 22 84 e4 9c f2 cb 45 33 f6 48 be b3 01 00 00 00 01 00 00 48 85 c0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_AAJ_2147983446_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AAJ!AMTB"
        threat_id = "2147983446"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\Documents\\Visual Studio 2010\\Projects\\Microsoft.VC80.ATL.manifest\\Release\\Microsoft.VC80.ATL.manifest.pdb" ascii //weight: 10
        $x_1_2 = "/c start \"\" \"%s\" \"%s\",SSOStringBundle \"%s\"" wide //weight: 1
        $x_1_3 = "/c start \"\" \"%s\" \"%s\",Microsoft_VC80_CRT_manifest \"%s\"" wide //weight: 1
        $x_1_4 = "%sOneDriveWidgetHost_26.198.%s.%s_26.199.%s.%s.exe" wide //weight: 1
        $x_1_5 = "bitsadmin.exe\" /transfer myJob_%u /download /priority foreground \"%s\" \"%s\"" wide //weight: 1
        $x_1_6 = "%s\\certutil.exe\" -urlcache -split -f" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 4 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ValleyRat_AAI_2147983538_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.AAI!AMTB"
        threat_id = "2147983538"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "AntiVirusDisableNotify" wide //weight: 1
        $x_1_2 = "[WARN]" wide //weight: 1
        $x_1_3 = "[Step 2] Security Center" wide //weight: 1
        $x_1_4 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" wide //weight: 1
        $x_1_5 = "promise already satisfied" ascii //weight: 1
        $x_1_6 = "$_Fake_no_copy_callable_adapter" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_KX_2147983547_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.KX!MTB"
        threat_id = "2147983547"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "IpDate" ascii //weight: 1
        $x_1_2 = "REMARK" ascii //weight: 1
        $x_1_3 = "\\Crown\\KeyLogs" ascii //weight: 1
        $x_1_4 = "TgDownloadTdata" ascii //weight: 1
        $x_1_5 = "inject+proxy apply" ascii //weight: 1
        $x_1_6 = "PoisonX persistent" ascii //weight: 1
        $x_1_7 = "sendLoginInfo:sent" ascii //weight: 1
        $x_1_8 = "MainThread:after-sleep" ascii //weight: 1
        $x_1_9 = "\\pipe\\CrownLoginKeyboardCommand-%lu" ascii //weight: 1
        $x_1_10 = "\\pipe\\CrownLoginKeyboardData-%lu" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_EN_2147983639_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.EN!MTB"
        threat_id = "2147983639"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b c8 8b c1 c1 e8 10 33 c1 69 c8 ?? ?? ?? ?? 8b c1 c1 e8 0f 33 c1 43 ?? ?? ?? ?? 69 d0 ?? ?? ?? ?? 8b c2 c1 e8 10 66 33 c8 66 33 ca 66 42 ?? ?? ?? ?? 49 ff c0 49 83 f8 0a 72}  //weight: 5, accuracy: Low
        $x_1_2 = "payload" ascii //weight: 1
        $x_1_3 = "no-run" ascii //weight: 1
        $x_1_4 = "silent" ascii //weight: 1
        $x_1_5 = "[force_open]" ascii //weight: 1
        $x_1_6 = "[hidden]" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_KY_2147983875_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.KY!MTB"
        threat_id = "2147983875"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "REMARK" ascii //weight: 1
        $x_1_2 = "GROUP" ascii //weight: 1
        $x_1_3 = "360tray.exe" ascii //weight: 1
        $x_1_4 = "Telegram.exe" ascii //weight: 1
        $x_1_5 = "onlyloadinmyself" ascii //weight: 1
        $x_1_6 = "InternetOpenUrlW" ascii //weight: 1
        $x_1_7 = "Software\\Tencent\\WeChat" ascii //weight: 1
        $x_1_8 = "NtAdjustPrivilegesToken" ascii //weight: 1
        $x_1_9 = "ConsentPromptBehaviorAdmin" ascii //weight: 1
        $x_1_10 = "\\DisplaySessionContainers.log" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_XR_2147984193_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.XR!MTB"
        threat_id = "2147984193"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Kq6QjX3pR9mNwHb8CjW2pYn6dK8Vq3MzG" ascii //weight: 1
        $x_1_2 = "TelegramUpdater.exe" ascii //weight: 1
        $x_1_3 = "svchost.exe" ascii //weight: 1
        $x_1_4 = "C:\\tg_zip_debug.txt" ascii //weight: 1
        $x_1_5 = "tupdates.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_HX_2147985664_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.HX!MTB"
        threat_id = "2147985664"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 0f b6 0c 38 49 ff c0 8b 44 24 ?? 33 c1 69 c0 ?? ?? ?? ?? 89 44 24 ?? 4c 3b c3 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ValleyRat_GK_2147985713_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ValleyRat.GK!MTB"
        threat_id = "2147985713"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {fe c7 8d 95 ?? ?? ?? ?? 0f b6 c7 03 d0 8a 1a 02 cb 0f b6 c1 88 8d ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 03 c8 0f b6 01 88 02 88 19 0f b6 02 8a 8d ?? ?? ?? ?? 02 c3 0f b6 c0 0f b6 84 05 ?? ?? ?? ?? 30 04 3e 46 81 fe ?? ?? ?? ?? 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

