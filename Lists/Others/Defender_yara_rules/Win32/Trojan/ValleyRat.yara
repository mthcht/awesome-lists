rule Trojan_Win32_ValleyRat_AVA_2147929127_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AVA!MTB"
        threat_id = "2147929127"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {53 56 57 6a 00 6a 00 68 04 01 00 00 8d 44 24 24 8b f9 50 68 b0 53 40 00 89 7c 24 24 6a 00 89 7c 24 28 ff 15}  //weight: 2, accuracy: High
        $x_1_2 = {2b 45 e0 6a 40 68 00 30 00 00 50 6a 00 ff 15 ?? ?? ?? ?? 8b f0 85 f6}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AVA_2147929127_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AVA!MTB"
        threat_id = "2147929127"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {50 68 c8 51 41 00 8b 4d fc 51 e8 ?? ?? ?? ?? 83 c4 0c 6a 00 6a 00 68 ec 51 41 00 68 20 52 41 00 68 30 52 41 00 6a 00 ff 15}  //weight: 3, accuracy: Low
        $x_1_2 = "Successfully created scheduled task" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_BSA_2147929167_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.BSA!MTB"
        threat_id = "2147929167"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b 54 24 0c 8b 4c 24 04 85 d2 74 69 33 c0 8a 44 24 08 84 c0 75 16 81 fa 80 00 00 00 72 0e 83 3d 08 13 58 00 00 74 05 e9 0b 9d}  //weight: 10, accuracy: High
        $x_5_2 = {66 0f ef c0 51 53 8b c1 83 e0 0f 85 c0 75 7f 8b c2 83 e2 7f c1 e8 07 74 37 8d a4 24}  //weight: 5, accuracy: High
        $x_5_3 = {8b d8 f7 db 83 c3 10 2b d3 33 c0 52 8b d3 83 e2 03 74 06}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_BSA_2147929167_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.BSA!MTB"
        threat_id = "2147929167"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {55 8b ec 56 eb 13 ?? ?? ?? ?? ?? 85 c0 74 19 ff 75 08 ff d0 59 85 c0 74 0f ff 75 08 e8 97 e9 0f 00 8b f0 59 85 f6 74 de 8b c6}  //weight: 10, accuracy: Low
        $x_2_2 = {85 c0 74 19 ff 75 08 ff d0 59 85 c0 74 0f ff 75 08}  //weight: 2, accuracy: High
        $x_2_3 = {ff 73 64 c7 45 d4 ?? ?? ?? ?? ff d6 6a 04 8d 45 d4 50 68}  //weight: 2, accuracy: Low
        $x_8_4 = {8b 44 24 10 89 6c 24 10 8d 6c 24 10 2b e0 53 56 57 a1 ?? ?? ?? ?? 31 45 fc 33 c5 50 89 65 e8 ff 75 f8 8b 45 fc c7 45 fc ?? ?? ?? ?? 89 45 f8 8d 45 f0 64 a3 00}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_BJK_2147934531_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.BJK!MTB"
        threat_id = "2147934531"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {ff d5 99 b9 3e 00 00 00 f7 f9 46 3b f3 8a 54 14 10 88 54 3e ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_MHS_2147934902_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.MHS!MTB"
        threat_id = "2147934902"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8d 04 49 8d 04 45 07 00 00 00 35 84 18 f1 ba 03 05 c8 f6 42 00 68 08 0a 43 00 ff d0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AVE_2147943647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AVE!MTB"
        threat_id = "2147943647"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {53 83 ec 1c 8b 45 08 8b 58 04 8b 30 c7 44 24 0c ?? ?? ?? ?? c7 44 24 08 ?? ?? ?? ?? 8b 03 c7 04 24 ?? ?? ?? ?? 89 44 24 04 ff 15 ?? ?? ?? ?? 8b 0b 89 c7 83 ec 10 f3 a4 ff d0 8d 65 f4 31 c0 5b}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_PCO_2147945120_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.PCO!MTB"
        threat_id = "2147945120"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 54 0d f4 0f b6 1c 38 2b da 81 e3 ff 00 00 80 79 08 4b 81 cb 00 ff ff ff 43 41 88 1c 38 40 83 e1 07 3b c6}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AVY_2147945345_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AVY!MTB"
        threat_id = "2147945345"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {50 ff d6 68 ?? ?? ?? ?? 8d 85 fc f7 ff ff 50 ff d6 68 ?? ?? ?? ?? 8d 85 fc f7 ff ff 50 ff d6 68 ?? ?? ?? ?? 8d 85 fc f7 ff ff 50 ff d6 68 ?? ?? ?? ?? 8d 85 fc f7 ff ff 50 ff d6 bb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AVY_2147945345_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AVY!MTB"
        threat_id = "2147945345"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c6 45 a8 49 c6 45 a9 6e c6 45 aa 74 c6 45 ab 65 c6 45 ac 72 c6 45 ad 6e c6 45 ae 65 c6 45 af 74 c6 45 b0 4f c6 45 b1 70 c6 45 b2 65 c6 45 b3 6e c6 45 b4 41 c6 45 b5 00 c6 45 94 49 c6 45 95 6e c6 45 96 74 c6 45 97 65 c6 45 98 72 c6 45 99 6e c6 45 9a 65 c6 45 9b 74 c6 45 9c 43 c6 45 9d 6f c6 45 9e 6e c6 45 9f 6e c6 45 a0 65 c6 45 a1 63 c6 45 a2 74 c6 45 a3 41 c6 45 a4 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_GVA_2147955992_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.GVA!MTB"
        threat_id = "2147955992"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {34 6e d0 06 84 2a 48 b6 69 d4 d1 52 ad}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_YAH_2147956007_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.YAH!MTB"
        threat_id = "2147956007"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 4d fc 03 4d f4 0f b6 11 83 f2 21 8b 45 fc 03 45 f4 88 10}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_NVA_2147956332_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.NVA!MTB"
        threat_id = "2147956332"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "TCGamerUpdateMain" ascii //weight: 2
        $x_1_2 = "\\jincheng.bat" ascii //weight: 1
        $x_1_3 = "\\backup.dll" ascii //weight: 1
        $x_1_4 = "\\jincheng.pid" ascii //weight: 1
        $x_1_5 = "BackupDLLPath" ascii //weight: 1
        $x_1_6 = "BackupProcessPath" ascii //weight: 1
        $x_1_7 = "goto CheckProcess" ascii //weight: 1
        $x_1_8 = "Update.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_CG_2147957827_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.CG!MTB"
        threat_id = "2147957827"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {81 f2 88 00 00 00 83 f2 66 8b 45 ?? 88 90 ?? ?? ?? ?? eb}  //weight: 5, accuracy: Low
        $x_5_2 = {0f b6 82 00 ?? ?? ?? 83 f0 1a 8b 4d ?? 88 81 ?? ?? ?? ?? eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AMTB_2147959263_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat!AMTB"
        threat_id = "2147959263"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = {8b 56 08 8b 45 14 8d 3c 11 8b 55 08 0f b6 04 02 99 bb c8 01 00 00 f7 fb ff 45 08 b8 cd cc cc cc 80 c2 36 30 17 f7 e1 c1 ea 03 8d 04 92 03 c0 8b d1 2b d0}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AMTB_2147959263_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat!AMTB"
        threat_id = "2147959263"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "http://192.238.184.214/86.bin" ascii //weight: 2
        $x_2_2 = "\\adadad\\Release\\adadad.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AMTB_2147959263_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat!AMTB"
        threat_id = "2147959263"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "%s\\Document\\_\\_\\_\\_\\_" ascii //weight: 1
        $x_1_2 = "_\\_\\_\\_\\document.bat" ascii //weight: 1
        $x_1_3 = "C:\\Users\\Administrator\\Desktop\\msimg32\\x64\\Release\\msimg32.pdb" ascii //weight: 1
        $x_1_4 = "D:\\Malware Project\\msimg32\\x64\\Release\\msimg32.pdb" ascii //weight: 1
        $x_1_5 = "msimg32.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_Win32_ValleyRat_AMTB_2147959263_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat!AMTB"
        threat_id = "2147959263"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "Windows\\SysWOW64\\tracerpt.exe" ascii //weight: 6
        $x_6_2 = "Windows\\System32\\tracerpt.exe" ascii //weight: 6
        $x_6_3 = "|0:db|0:lk|0:hs|0:ld|0:ll|0:hb|0:pj|" ascii //weight: 6
        $x_2_4 = "IsDebuggerPresent" ascii //weight: 2
        $x_2_5 = "SleepConditionVariableCS" ascii //weight: 2
        $x_2_6 = "WakeAllConditionVariable" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_6_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_ValleyRat_AMTB_2147959263_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat!AMTB"
        threat_id = "2147959263"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "|jp:1|bh:0|ll:0|dl:1|sh:0|kl:0|bd:0|ur:https://shougong9.com/hm.txt|" ascii //weight: 1
        $x_1_2 = "ps:3f7ac1852d9e46b071f308ad5ce92467b81a934fd2607ec538a9158b4cd702f6|" ascii //weight: 1
        $x_1_3 = ".dll_bin" ascii //weight: 1
        $x_1_4 = "http://appfenxiang.com/hm.txt" ascii //weight: 1
        $x_1_5 = "https://shougong9.com/hm.txt" ascii //weight: 1
        $x_1_6 = "WinHttpSendRequest" ascii //weight: 1
        $x_1_7 = "WinHttpOpenRequest" ascii //weight: 1
        $x_1_8 = "WinHttpReadData" ascii //weight: 1
        $x_1_9 = "WinHttpCrackUrl" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (8 of ($x*))
}

rule Trojan_Win32_ValleyRat_A_2147960478_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.A!AMTB"
        threat_id = "2147960478"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "schtasks /create /tn \"MicroStartApp\" /tr \"%s\" /sc onlogon /rl highest /f" ascii //weight: 3
        $x_3_2 = "C:\\Users\\AdministratorVersion\\glibcVersion\\%s.exe" ascii //weight: 3
        $x_2_3 = "Add-MpPreference -ExclusionPath %s" ascii //weight: 2
        $x_1_4 = "powershell.exe" ascii //weight: 1
        $x_1_5 = "%S#[k" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_BMD_2147960763_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.BMD!MTB"
        threat_id = "2147960763"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {74 10 3b f9 7e ?? 8b 46 08 80 34 08 ?? 41 3b cf 7c}  //weight: 2, accuracy: Low
        $x_2_2 = "%s\\shell\\open\\command" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AP_2147961170_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AP!MTB"
        threat_id = "2147961170"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 f8 83 e0 0f 30 ca 80 c1 07 32 90 12 6c 42 00 89 f8 47 83 e0 1f 32 90 f2 6b 42 00 8b 46 08 88 14 18 43 81 ff ca 09 00 00 75 cf}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AP_2147961170_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AP!MTB"
        threat_id = "2147961170"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {89 45 f8 8b 45 fc 0f b6 84 05 ?? ?? ?? ?? 89 45 f0 8b 45 fc 8b 4d f8 8a 8c 0d ?? ?? ?? ?? 88 8c 05 ?? ?? ?? ?? 8b 45 f8 8a 4d f0 88 8c 05 ?? ?? ?? ?? 8b 45 fc 0f b6 84 05 ?? ?? ?? ?? 8b 4d f8 0f b6 8c 0d ?? ?? ?? ?? 03 c1 25 ff 00 00 80 79 ?? 48 0d 00 ff ff ff 40 0f b6 84 05 ?? ?? ?? ?? 8b 4d 10 03 4d f4 0f b6 09 33 c8 8b 45 10 03 45 f4 88 08 e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_BCMD_2147963824_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.BCMD!MTB"
        threat_id = "2147963824"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b6 02 99 be ?? ?? ?? ?? f7 fe 83 c2 ?? 8b 45 ?? 0f be 0c 01 33 ca 8b 55 ?? 8b 42 ?? 8b 55 ?? 88 0c 10 eb}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_CQ_2147964038_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.CQ!MTB"
        threat_id = "2147964038"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {34 56 8b 8d 88 fe ff ff 83 c4 04 88 04 11 42 89 95 94 fe ff ff eb 06}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_CQ_2147964038_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.CQ!MTB"
        threat_id = "2147964038"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0f 10 04 01 0f 28 ca 0f 57 c8 0f 11 0c 01 0f 10 80 ?? ?? ?? ?? 0f 28 ca 0f 57 c8 0f 11 88 ?? ?? ?? ?? 0f 10 04 02 0f 28 ca 0f 57 c8 0f 11 0c 02 0f 10 04 06 0f 28 ca 0f 57 c8 0f 11 0c 06 83 c0 40 3d 80 09 00 00 72 ?? 3d ?? 09 00 00 73 ?? 80 b0 40 49 42 00 be 40 3d ?? 09 00 00 72}  //weight: 4, accuracy: Low
        $x_1_2 = "\\Launche" ascii //weight: 1
        $x_1_3 = "/create /tn \"\\Microsoft\\Windows\\AppID\\SystemUpdate\" /sc onlogon" ascii //weight: 1
        $x_1_4 = "/daemon" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_ARP_2147964707_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.ARP!AMTB"
        threat_id = "2147964707"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "http://45.203.220.135:8080/output_86.bin" ascii //weight: 1
        $x_1_2 = "[+] Downloaded and encrypted %d bytes" ascii //weight: 1
        $x_1_3 = "[*] Starting encrypted download loader" ascii //weight: 1
        $x_1_4 = "runas" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AYV_2147966168_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AYV!MTB"
        threat_id = "2147966168"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 45 d4 b9 12 00 00 00 c7 45 e4 4b 00 00 00 be e0 b4 01 10 c7 45 e8 4f 00 00 00 8b f8 f3 a5 83 c4 04 66 a5 a4 c6 40 4b 00 8d 55 d4 c7 45 fc 00 00 00 00 8d 4d c8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AYV_2147966168_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AYV!MTB"
        threat_id = "2147966168"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {ff d0 ff 35 b0 80 43 00 e8 ?? ?? ?? ?? ff 35 b0 80 43 00 8b f0 6a 00 56 e8 ?? ?? ?? ?? ff 35 b0 80 43 00 ff 35 b8 80 43 00 56 e8 ?? ?? ?? ?? 83 c4 1c 8d 45 bc 50 ff 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_ORB_2147966937_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.ORB!MTB"
        threat_id = "2147966937"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {83 7d e4 1e 7d 2a 8b 4d e0 33 4d dc 03 4d e4 89 4d e0 8b 55 dc 23 55 e0 8b 45 e4 d1 e0 0b d0 89 55 dc 83 7d e4 0f 75 06}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_APR_2147968029_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.APR!AMTB"
        threat_id = "2147968029"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "D:\\vs2012\\project\\myf\\Release\\myf.pdb" ascii //weight: 15
        $x_3_2 = "ocuments and Settings\\All Users\\Documents\\xqowmwew.exe" ascii //weight: 3
        $x_2_3 = "/c timeout /t 4 /nobreak && del /f /q \"%s\"" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AVR_2147969428_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AVR!MTB"
        threat_id = "2147969428"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b f0 85 f6 75 49 33 c9 66 0f 1f 44 00 00 8a 81 ?? ?? ?? ?? 34 4a 88 84 0c ?? 00 00 00 41 83 f9 0c 7c}  //weight: 2, accuracy: Low
        $x_1_2 = {33 44 24 0c a3 ?? ?? ?? ?? 8d 44 24 18 50 ff 15 ?? ?? ?? ?? 8b 4c 24 1c 33 4c 24 18}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AVR_2147969428_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AVR!MTB"
        threat_id = "2147969428"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8a 54 34 5c 8d 8c 24 5b 01 00 00 2b ce 8a 01 88 44 34 5c 46 88 11 81 fe 80}  //weight: 2, accuracy: High
        $x_1_2 = {53 6a 00 ff d5 50 ff 15 ?? ?? ?? ?? 6a 00 ff 74 24 14 ff 15 ?? ?? ?? ?? 33 c0 eb 56 8d 44 24 1c c7 44 24 1c ?? ?? ?? ?? 50 53 6a 00 6a 01 6a 00 ff 74 24 28}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AVR_2147969428_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AVR!MTB"
        threat_id = "2147969428"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {8d 85 d0 fd ff ff 51 0f 47 85 d0 fd ff ff 50 6a 0c 68 58 88 00 10 51 ff b5 5c fd ff ff 8d 8d 2c fd ff ff e8 ?? ?? ?? ?? 68 9c 84 00 10 8d 95 2c fd ff ff c6 45 fc 03 8d 8d b8 fd ff ff e8 ?? ?? ?? ?? 83 c4 04 c6 45 fc 05 8b 8d 40 fd ff ff}  //weight: 3, accuracy: Low
        $x_2_2 = {d1 f9 51 50 8d 8d 44 fd ff ff e8 ?? ?? ?? ?? 68 2c 88 00 10 8d 95 44 fd ff ff c7 45 fc 00 00 00 00 8d 8d d0 fd ff ff}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_C_2147973600_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.C!AMTB"
        threat_id = "2147973600"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "C:\\Users\\Public\\Downloads\\pocket.exe" ascii //weight: 2
        $x_1_2 = "\\CSS\\Release\\CSS.pdb" ascii //weight: 1
        $x_2_3 = "http://198.176.60.32/" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_BAA_2147973694_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.BAA!MTB"
        threat_id = "2147973694"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 55 ec 8b 45 f4 01 d0 8b 4d ec 8b 55 f4 01 ca 0f b6 12 89 d1 8b 15 ?? ?? ?? ?? 31 ca 88 10 83 45 ec 01 8b 45 ec 3b 45 e4}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_PLA_2147976273_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.PLA!MTB"
        threat_id = "2147976273"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 6b c0 34 2a d0 80 c2 31 32 14 37 88 16 8b 55 f8 83 f9 18}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_OLZ_2147976322_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.OLZ!MTB"
        threat_id = "2147976322"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8a c8 c0 e1 03 2a c8 80 c1 2d 32 ca 88 4c 05 ec 40 83 f8 10 7c ea}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_SYT_2147976323_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.SYT!MTB"
        threat_id = "2147976323"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {2d 24 7e e2 bb 21 be 45 2f b8 2f 92 60 26 26 6e 7d 0a 30 12 e8 3c 76 50 ce 13 90 88 a8 5e fd 7a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AT_2147977198_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AT!MTB"
        threat_id = "2147977198"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {89 55 f8 8b 45 fc 0f b6 8c 05 ?? ?? ?? ?? 89 4d f0 8b 55 fc 8b 45 f8 8a 8c 05 ?? ?? ?? ?? 88 8c 15 ?? ?? ?? ?? 8b 55 f8 8a 45 f0 88 84 15 ?? ?? ?? ?? 8b 4d fc 0f b6 94 0d ?? ?? ?? ?? 8b 45 f8 0f b6 8c 05 ?? ?? ?? ?? 03 d1 81 e2 ff 00 00 80 79 ?? 4a 81 ca 00 ff ff ff 42 0f b6 94 15 ?? ?? ?? ?? 8b 45 10 03 45 f4 0f b6 08 33 ca 8b 55 10 03 55 f4 88 0a e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_CH_2147977540_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.CH!MTB"
        threat_id = "2147977540"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {b8 aa 00 00 00 66 33 44 ?? 94 66 89 44 ?? e4}  //weight: 10, accuracy: Low
        $x_2_2 = "AVAST" ascii //weight: 2
        $x_2_3 = "SOPHOS" ascii //weight: 2
        $x_2_4 = "SENTINELAGENT" ascii //weight: 2
        $x_2_5 = "FORTICLIENT" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_BC_2147977595_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.BC!MTB"
        threat_id = "2147977595"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f 10 04 01 0f 28 ca 0f 57 c8 0f 11 0c 01 0f 10 84 05 ?? ?? ?? ?? 0f 28 ca 0f 57 c2 0f 11 84 05 ?? ?? ?? ?? 0f 10 04 06 0f 57 c2 0f 11 04 06 0f 10 04 03 0f 57 c8 0f 11 0c 03 83 c0 40 3b c2 72 ?? 8b 1d ?? ?? ?? ?? 3b c7 73 ?? 80 b4 05 34 c3 f0 ff 7b 40 3b c7 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_BF_2147977682_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.BF!MTB"
        threat_id = "2147977682"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 45 f4 8b 48 08 8b 45 14 03 45 f8 0f b6 00 99 be c8 01 00 00 f7 fe 83 c2 36 8b 45 fc 0f be 04 01 33 c2 8b 4d f4 8b 49 08 8b 55 fc 88 04 11 8b 45 f8 40 89 45 f8 8b 45 fc 99 6a 0a 59 f7 f9 85 d2 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_DK_2147978037_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.DK!MTB"
        threat_id = "2147978037"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {83 c2 01 0f b6 d2 0f b6 44 14 08 01 c1 0f b6 c9 0f b6 5c 0c 08 88 5c 14 08 88 44 0c 08 02 44 14 08 0f b6 c0 0f b6 44 04 08 30 07 83 c7 01 39 fe 75}  //weight: 4, accuracy: High
        $x_2_2 = {89 d1 0f b6 1c 16 83 e1 07 0f b6 04 0f 01 d8 89 c1 0f b6 04 24 01 c8 0f b6 c0 0f b6 4c 04 08 89 04 24 88 0c 16 83 c2 01 88 5c 04 08 81 fa 00 01 00 00 75}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_BV_2147978580_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.BV!MTB"
        threat_id = "2147978580"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {fe c2 88 96 ?? ?? ?? ?? 0f b6 d2 8a 04 32 02 c1 88 86 ?? ?? ?? ?? 8a 0c 32 0f b6 c0 8a 04 30 88 04 32 0f b6 86 ?? ?? ?? ?? 88 0c 30 0f b6 86 ?? ?? ?? ?? 8a 96 ?? ?? ?? ?? 0f b6 0c 30 0f b6 c2 0f b6 04 30 03 c8 0f b6 c1 8b 4d 08 8a 04 30 32 04 0f 88 01 41 89 4d 08 8a 8e ?? ?? ?? ?? 83 eb 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AAH_2147979604_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AAH!AMTB"
        threat_id = "2147979604"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "SOFTWARE\\Perlibser" wide //weight: 1
        $x_1_2 = "CTcpClient::Start" ascii //weight: 1
        $x_1_3 = "MiniDumpWriteDump" ascii //weight: 1
        $x_1_4 = "%s%sabrt_%04d%02d%02d_%02d%02d%02d_%s.dmp" wide //weight: 1
        $x_1_5 = "QLY2025Dumps" wide //weight: 1
        $x_1_6 = "\\Sessions\\%d\\BaseNamedObjects\\MMPP*%p" wide //weight: 1
        $x_1_7 = "NoManOrWomanIsWorthYourTearsAndTheOneWhoIsWontMakeYouCry" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_CY_2147980469_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.CY!MTB"
        threat_id = "2147980469"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f 10 04 01 0f 28 ca 0f 57 c8 0f 11 0c 01 0f 10 80 ?? ?? ?? ?? 0f 28 ca 0f 57 c8 0f 11 88 ?? ?? ?? ?? 0f 10 04 02 0f 28 ca 0f 57 c8 0f 11 0c 02 0f 10 04 06 0f 28 ca 0f 57 c8 0f 11 0c 06 83 c0 40 3d 80 09 00 00 72 ?? 3d ?? 09 00 00 73 ?? 80 b0 20 69 41 00 be 40 3d ?? 09 00 00 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AAG_2147980829_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AAG!AMTB"
        threat_id = "2147980829"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\ship\\atlmfc\\src\\mfc\\QGBoxHyperVRepair\\Release\\QGBoxHyperVRepair.pdb" ascii //weight: 10
        $x_1_2 = "CheckRemoteDebugCreateThreadpoolSetThreadpoolTim" ascii //weight: 1
        $x_1_3 = "FakeToolbar.bmp" wide //weight: 1
        $x_1_4 = "QGBoxHyperVRepair.AppID.NoVersion" wide //weight: 1
        $x_1_5 = "PDFCore8" wide //weight: 1
        $x_1_6 = "(*.bat)|*.bat|" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_JX_2147982271_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.JX!MTB"
        threat_id = "2147982271"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "IpDate" ascii //weight: 1
        $x_1_2 = "penc_cOW" ascii //weight: 1
        $x_1_3 = "kOw7#Ow.OOwA#OwDdOw" ascii //weight: 1
        $x_1_4 = "OpenClipboard" ascii //weight: 1
        $x_1_5 = "SetWindowsHookExW" ascii //weight: 1
        $x_1_6 = "InternetWriteFile" ascii //weight: 1
        $x_1_7 = "BitBlt" ascii //weight: 1
        $x_1_8 = "GetForegroundWindow" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_EB_2147982819_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.EB!MTB"
        threat_id = "2147982819"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {fe c6 8d b5 ?? ?? ?? ?? 0f b6 c6 03 f0 8a 16 02 ca 0f b6 c1 88 8d ?? ?? ?? ?? 8d 8d ?? ?? ?? ?? 03 c8 0f b6 01 88 06 88 11 0f b6 06 0f b6 ca 03 c8 0f b6 c1 8a 8d ?? ?? ?? ?? 0f b6 84 05 ?? ?? ?? ?? 30 04 3b 43 81 fb 69 9b 12 00 72}  //weight: 5, accuracy: Low
        $x_2_2 = {8a 44 0c 04 34 5a 88 44 0c 30 41 83 f9 2b 72}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_EL_2147983364_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.EL!MTB"
        threat_id = "2147983364"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {fe c6 8d b5 ?? ?? ?? ?? 0f b6 c6 03 f0 8a 16 02 ca 0f b6 c1 88 8d ?? ?? ?? ?? 8d 8d ?? ?? ?? ?? 03 c8 0f b6 01 88 06 88 11 0f b6 06 0f b6 ca 03 c8 0f b6 c1 8a 8d ?? ?? ?? ?? 0f b6 84 05 ?? ?? ?? ?? 30 04 3b 43 81 fb 82 91 12 00 72}  //weight: 5, accuracy: Low
        $x_2_2 = {8b c6 8a 9c 35 ?? ?? ?? ?? 33 d2 8d 8d ?? ?? ?? ?? f7 f7 0f b6 82 ?? ?? ?? ?? 02 c3 02 f8 0f b6 c7 03 c8 0f b6 01 88 84 35 ?? ?? ?? ?? 46 88 19 81 fe 00 01 00 00 7c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_YU_2147983545_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.YU!MTB"
        threat_id = "2147983545"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {bf 6c bf 12 10 57 8d 85 ec f7 ff ff 50 ff d6 68 68 bf 12 10 8d 85 ec f7 ff ff 50 ff d6 68 64 bf 12 10 8d 85 ec f7 ff ff 50 ff d6 57 8d 85 ec f7 ff ff 50 ff d6 68 60 bf 12 10 8d 85 ec f7 ff ff 50 ff d6 68 5c bf 12 10 8d 85 ec f7 ff ff 50 ff d6 68 58 bf 12 10 8d 85 ec f7 ff ff 50 ff d6 68 54 bf 12 10 8d 85 ec f7 ff ff 50 ff d6 68 50 bf 12 10 8d 85 ec f7 ff ff 50 ff d6 bf 4c bf 12 10 57 8d 85 ec f7 ff ff 50 ff d6 57 8d 85 ec f7 ff ff 50 ff d6 8d 45 ec 50 8d 85 ec f7 ff ff 50 ff 15 c4 b2 12 10 50 ff 15 c0 b2 12 10 6a 40 68 00 30 00 00 ff b5 e8 f7 ff ff 6a 00 53 ff d0 85 c0 74 16 6a 00 ff b5 e8 f7 ff ff ff b5 e4 f7 ff ff 50 53 ff 15 d0 b2 12 10}  //weight: 6, accuracy: High
        $x_2_2 = "SSOStringBundle" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_EV_2147984114_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.EV!MTB"
        threat_id = "2147984114"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 84 3d ?? ?? ?? ?? 88 84 35 ?? ?? ?? ?? 88 8c 3d ?? ?? ?? ?? 0f b6 84 35 e0 fe ff ff 8b 4d ec 03 c2 8b 55 e8 0f b6 c0 0f b6 84 05 ?? ?? ?? ?? 30 04 11 42 8b 4d f0 8b 45 f4 2b c1 89 4d ec 8b 4d f4 89 55 e8 3b d0 72}  //weight: 5, accuracy: Low
        $x_2_2 = {33 d2 88 45 ff 8b c1 f7 f7 0f be 82 ?? ?? ?? ?? 0f b6 55 ff 03 f0 03 f2 81 e6 ff 00 00 80 79 08 4e 81 ce 00 ff ff ff 46 0f b6 84 35 ?? ?? ?? ?? 88 84 0d ?? ?? ?? ?? 41 8a 45 ff 88 84 35 ?? ?? ?? ?? 81 f9 00 01 00 00 7c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_EW_2147984192_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.EW!MTB"
        threat_id = "2147984192"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {fe c7 8d 95 ?? ?? ?? ?? 0f b6 c7 03 d0 8a 1a 02 cb 0f b6 c1 88 8d ?? ?? ?? ?? 8d 8d ?? ?? ?? ?? 03 c8 0f b6 01 88 02 88 19 0f b6 02 8a 8d ?? ?? ?? ?? 02 c3 0f b6 c0 0f b6 84 05 ?? ?? ?? ?? 30 04 3e 46 81 fe 69 9b 12 00 72}  //weight: 4, accuracy: Low
        $x_4_2 = {fe c7 8d 95 ?? ?? ?? ?? 0f b6 c7 03 d0 8a 1a 02 cb 0f b6 c1 88 8d ?? ?? ?? ?? 8d 8d ?? ?? ?? ?? 03 c8 0f b6 01 88 02 88 19 0f b6 02 8a 8d ?? ?? ?? ?? 02 c3 0f b6 c0 0f b6 84 05 ?? ?? ?? ?? 30 04 3e 46 81 fe 82 91 12 00 72}  //weight: 4, accuracy: Low
        $x_2_3 = {8b c6 8a 9c 35 ?? ?? ?? ?? 33 d2 f7 f1 8d 8d ?? ?? ?? ?? 0f b6 82 ?? ?? ?? ?? 02 c3 02 f8 0f b6 c7 03 c8 0f b6 01 88 84 35 ?? ?? ?? ?? 46 88 19 b9 0b 00 00 00 81 fe 00 01 00 00 7c}  //weight: 2, accuracy: Low
        $x_1_4 = "hide.log" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_4_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_ValleyRat_AAN_2147984843_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AAN!AMTB"
        threat_id = "2147984843"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "@echo off" ascii //weight: 1
        $x_1_2 = "WangWang_Block_out_" wide //weight: 1
        $x_1_3 = "netsh.exe advfirewall firewall delete rule name=\"WangWang_Allow_RDP_3389" wide //weight: 1
        $x_1_4 = "netsh.exe advfirewall firewall delete rule name=\"WangWang_NetGuard_Allow_Controller_Out" wide //weight: 1
        $x_1_5 = "%s\\shell\\open\\command" wide //weight: 1
        $x_1_6 = "UdstHijackEnabled" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_FB_2147984884_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.FB!MTB"
        threat_id = "2147984884"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {8a d9 02 db 02 db 02 db 2a d9 8d 34 29 02 d8 32 1c 37 41 88 1e 83 f9 20 7c}  //weight: 3, accuracy: High
        $x_2_2 = {8d 04 11 b3 0b f6 eb 8d 34 29 32 04 37 41 88 06 83 f9 10 7c}  //weight: 2, accuracy: High
        $x_2_3 = {8a 94 0c 88 01 00 00 30 14 0e 41 3b c8 72}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_AV_2147985088_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.AV!MTB"
        threat_id = "2147985088"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {68 e8 f1 00 10 57 a3 70 69 01 10 e8 ?? ?? ?? ?? 8b f0 68 f8 f1 00 10 57 89 35 74 69 01 10 e8 ?? ?? ?? ?? 68 04 f2 00 10 57 a3 78 69 01 10 e8 ?? ?? ?? ?? 83 c4 40 a3 7c 69 01 10 68 14 f2 00 10 57 e8 ?? ?? ?? ?? 68 24 f2 00 10 57 a3 80 69 01 10 e8 ?? ?? ?? ?? 68 38 f2 00 10 57 a3 84 69 01 10 e8}  //weight: 3, accuracy: Low
        $x_2_2 = {68 5c f3 00 10 ff 15 ?? ?? ?? ?? a3 d4 69 01 10 85 c0 0f 84 98 00 00 00 68 68 f3 00 10 50 ff 15 ?? ?? ?? ?? 85 c0 75 07 a3 48 69 01 10 eb 61 68 84 f3 00 10}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_FG_2147985225_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.FG!MTB"
        threat_id = "2147985225"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {fe c7 8d 95 ?? ?? ?? ?? 0f b6 c7 03 d0 8a 1a 02 cb 0f b6 c1 88 8d ?? ?? ?? ?? 8d 8d ?? ?? ?? ?? 03 c8 0f b6 01 88 02 88 19 0f b6 02 8a 8d ?? ?? ?? ?? 02 c3 0f b6 c0 0f b6 84 05 ?? ?? ?? ?? 30 04 3e 46 81 fe 83 8f 12 00 72}  //weight: 5, accuracy: Low
        $x_5_2 = {fe c7 8d 95 ?? ?? ?? ?? 0f b6 c7 03 d0 8a 1a 02 cb 0f b6 c1 88 8d ?? ?? ?? ?? 8d 8d ?? ?? ?? ?? 03 c8 0f b6 01 88 02 88 19 0f b6 02 8a 8d ?? ?? ?? ?? 02 c3 0f b6 c0 0f b6 84 05 ?? ?? ?? ?? 30 04 3e 46 81 fe 83 91 12 00 72}  //weight: 5, accuracy: Low
        $x_5_3 = {fe c7 8d 95 ?? ?? ?? ?? 0f b6 c7 03 d0 8a 1a 02 cb 0f b6 c1 88 8d ?? ?? ?? ?? 8d 8d ?? ?? ?? ?? 03 c8 0f b6 01 88 02 88 19 0f b6 02 8a 8d ?? ?? ?? ?? 02 c3 0f b6 c0 0f b6 84 05 ?? ?? ?? ?? 30 04 3e 46 81 fe 82 91 12 00 72}  //weight: 5, accuracy: Low
        $x_1_4 = "\\hide." ascii //weight: 1
        $x_1_5 = "powershell -Command \"Expand-Archive -Path '%s' -DestinationPath '%s' -Force" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 2 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_ValleyRat_FK_2147985366_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.FK!MTB"
        threat_id = "2147985366"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {39 7d d0 8d 4d bc 8b c6 0f 47 4d bc 33 d2 f7 75 cc 39 7d e8 8d 45 d4 0f 47 45 d4 8a 0c 0a 30 0c 30 46 8b 4d e4 3b f1 72}  //weight: 3, accuracy: High
        $x_2_2 = {83 7c 24 24 0f 8d 4c 24 10 8b c3 0f 47 4c 24 10 33 d2 f7 74 24 20 8a 04 0a 30 04 33 43 3b df 72}  //weight: 2, accuracy: High
        $x_2_3 = {8b 45 e0 03 45 d8 89 45 b4 8b 45 dc 03 c7 89 45 b0 8b 5d b8 8b 7d b4 8a 04 0f 32 44 13 04 8b 75 b0 88 04 0e 41 8b 34 13 3b ce 72}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ValleyRat_FL_2147985800_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ValleyRat.FL!MTB"
        threat_id = "2147985800"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ValleyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 55 14 8b 45 fc 0f b6 44 02 f4 99 bb c5 07 00 00 f7 fb 8b 7e 08 ff 45 14 b8 ?? ?? ?? ?? 80 c2 36 30 14 0f f7 e1 c1 ea 03 8d 04 92 03 c0 8b d1 2b d0 75 ?? 89 55 14 8b 7d 10 41 83 c7 f2 3b cf 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

